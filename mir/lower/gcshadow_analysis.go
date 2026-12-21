package lower

import (
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func formatFieldPath(path []int64) string {
	if len(path) == 0 {
		return ""
	}
	if len(path) == 1 {
		return strconv.FormatInt(path[0], 10)
	}
	var sb strings.Builder
	for i, p := range path {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.FormatInt(p, 10))
	}
	return sb.String()
}

// collectSSAPtrPaths returns the field-extract paths (each path is a chain of
// OpFieldExtract indices; nil/empty means the value itself is a pointer) for
// all GC pointers inside an SSA value of type tid, memoized in cache.
func collectSSAPtrPaths(l *opsLowerer, tid hir.TypeID, cache map[hir.TypeID][][]int64) [][]int64 {
	if cache != nil {
		if cached, ok := cache[tid]; ok {
			return cached
		}
	}
	var out [][]int64
	var walk func(cur hir.TypeID, prefix []int64, depth int)
	walk = func(cur hir.TypeID, prefix []int64, depth int) {
		if depth > 16 {
			return
		}
		td := l.typeDesc(cur)
		if td == nil {
			return
		}
		switch td.Kind {
		case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
			p := append([]int64(nil), prefix...)
			out = append(out, p)
		case hir.TypeString, hir.TypeSlice:
			p := append(append([]int64(nil), prefix...), 0)
			out = append(out, p)
		case hir.TypeInterface:
			p := append(append([]int64(nil), prefix...), 1)
			out = append(out, p)
		case hir.TypeStruct, hir.TypeTuple:
			if len(td.Fields) > 256 {
				return
			}
			for fi, f := range td.Fields {
				walk(f.Type, append(prefix, int64(fi)), depth+1)
			}
		case hir.TypeArray:
			if td.Len > 0 && td.Len <= 64 {
				for ai := int64(0); ai < td.Len; ai++ {
					walk(td.Elem, append(prefix, ai), depth+1)
				}
			}
		}
	}
	walk(tid, nil, 0)
	if cache != nil {
		cache[tid] = out
	}
	return out
}

func isNonGCBaseOp(l *opsLowerer, orig *mir.Func, vid mir.ValueID) bool {
	if int(vid) < 0 || int(vid) >= len(orig.Values) {
		return true
	}
	v := &orig.Values[vid]
	if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
		return true
	}
	switch v.Op {
	case mir.OpInitMem, mir.OpParam, mir.OpAlloc, mir.OpGlobalAddr,
		mir.OpConstInt, mir.OpConstBool, mir.OpConstFloat, mir.OpConstString,
		mir.OpConstNil, mir.OpConstComplex, mir.OpStore, mir.OpWriteBarrier:
		return true
	case mir.OpIntrinsic:
		if v.AuxSym == "llgo2.tls_ptr" || v.AuxSym == "llgo2.frameaddress" {
			return true
		}
	case mir.OpCall, mir.OpForeignCall:
		switch v.AuxSym {
		case "__llgo2_tls_ptr", "__llgo2_tls_rand_state", "__llgo2_gc_top",
			"__llgo2_dstack_push", "__llgo2_dstack_push_slow", "__llgo2_dstack_get_top":
			return true
		}
	case mir.OpConvert:
		// Pointer-to-int is not a pointer; int-to-pointer of constant is not GC.
		if l != nil && !l.isPtrKind(v.Type) && len(collectSSAPtrPaths(l, v.Type, nil)) == 0 {
			return true
		}
	}
	return false
}

// collectImmutableRootedArgs returns OpParam ValueIDs whose pointee is
// guaranteed caller-rooted and immutable throughout orig:
//   - arg0 closure .env pointer (HasClosureEnv)
//   - arg0 boxed receiver of *$iface value-method wrappers
//
// Extra safety guard: verify orig never writes through or escapes the pointer.
func collectImmutableRootedArgs(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl) map[mir.ValueID]bool {
	isClosureEnv := decl != nil && decl.HasClosureEnv
	isIfaceWrap := strings.HasSuffix(orig.Name, "$iface") || (decl != nil && strings.HasSuffix(decl.Sym, "$iface"))
	if !isClosureEnv && !isIfaceWrap {
		return nil
	}
	var cands []mir.ValueID
	for _, vid := range orig.Blocks[0].Values {
		v := &orig.Values[vid]
		if v.Op == mir.OpParam && v.AuxInt == 0 && l.isPtrKind(v.Type) {
			cands = append(cands, vid)
		}
	}
	if len(cands) == 0 {
		return nil
	}
	var out map[mir.ValueID]bool
	for _, argVid := range cands {
		derived := map[mir.ValueID]bool{argVid: true}
		for changed := true; changed; {
			changed = false
			for bi := range orig.Blocks {
				for _, vid := range orig.Blocks[bi].Values {
					if derived[vid] {
						continue
					}
					v := &orig.Values[vid]
					args := orig.ValueArgs(vid)
					switch v.Op {
					case mir.OpFieldAddr, mir.OpPtrIndex:
						if len(args) >= 1 && derived[args[0]] {
							derived[vid] = true
							changed = true
						}
					case mir.OpConvert:
						if len(args) >= 1 && derived[args[0]] && l.isPtrKind(v.Type) {
							derived[vid] = true
							changed = true
						}
					}
				}
			}
		}
		safe := true
		for bi := range orig.Blocks {
			b := &orig.Blocks[bi]
			if b.RetVal != mir.NoValue && derived[b.RetVal] {
				safe = false
				break
			}
			for _, vid := range b.Values {
				if derived[vid] {
					continue
				}
				v := &orig.Values[vid]
				args := orig.ValueArgs(vid)
				nData := len(args)
				if v.Op.RequiresMem() && nData > 0 {
					nData--
				}
				usedAt := -1
				usedMulti := false
				for k := 0; k < nData; k++ {
					if derived[args[k]] {
						if usedAt >= 0 {
							usedMulti = true
						}
						usedAt = k
					}
				}
				if usedAt < 0 {
					continue
				}
				switch v.Op {
				case mir.OpLoad:
					if usedAt != 0 || usedMulti {
						safe = false
					}
				case mir.OpCmpEq, mir.OpCmpNeq, mir.OpNilCheck:
					// Nil check / pointer comparison only.
				case mir.OpConvert:
					if l.isPtrKind(v.Type) {
						safe = false
					}
				default:
					safe = false
				}
				if !safe {
					break
				}
			}
			if !safe {
				break
			}
		}
		if safe {
			if out == nil {
				out = make(map[mir.ValueID]bool, len(cands))
			}
			out[argVid] = true
		}
	}
	return out
}

func stripPtrBase(l *opsLowerer, orig *mir.Func, vid mir.ValueID) mir.ValueID {
	cur := vid
	for step := 0; step < 16 && int(cur) >= 0 && int(cur) < len(orig.Values); step++ {
		v := &orig.Values[cur]
		args := orig.ValueArgs(cur)
		switch v.Op {
		case mir.OpFieldAddr, mir.OpPtrIndex, mir.OpUnsafeAdd:
			if len(args) >= 1 && args[0] != cur {
				cur = args[0]
				continue
			}
		case mir.OpConvert:
			if len(args) >= 1 && args[0] != cur && l.isPtrKind(orig.Values[args[0]].Type) {
				cur = args[0]
				continue
			}
		}
		break
	}
	return cur
}

func unwrapRootCore(l *opsLowerer, orig *mir.Func, vid mir.ValueID, path []int64, ctx rootUnwrapCtx) (mir.ValueID, []int64) {
	cur := vid
	curPath := path
	for step := 0; step < 32; step++ {
		if int(cur) < 0 || int(cur) >= len(orig.Values) {
			return mir.NoValue, nil
		}
		if isNonGCBaseOp(l, orig, cur) {
			return mir.NoValue, nil
		}
		v := &orig.Values[cur]
		args := orig.ValueArgs(cur)
		if v.Op == mir.OpLoad && (v.Flags&mir.FlagVolatile) == 0 && len(args) >= 1 {
			ptr := args[0]
			if ctx.nonGCAlloc != nil && ctx.nonGCAlloc[ptr] {
				return mir.NoValue, nil
			}
			if ctx.singleStoreSrc != nil {
				if src, ok := ctx.singleStoreSrc[ptr]; ok && src != cur {
					cur = src
					continue
				}
			}
			if ctx.singleFieldStoreSrc != nil || ctx.fieldInitZeroAllocs != nil {
				if len(curPath) >= 1 {
					if src, ok := ctx.singleFieldStoreSrc[fieldStoreKey{alloc: ptr, field: curPath[0]}]; ok && src != cur {
						cur = src
						curPath = curPath[1:]
						continue
					}
					if ctx.fieldInitZeroAllocs != nil && ctx.fieldInitZeroAllocs[ptr] {
						return mir.NoValue, nil
					}
				} else if int(ptr) >= 0 && int(ptr) < len(orig.Values) && orig.Values[ptr].Op == mir.OpFieldAddr {
					faArgs := orig.ValueArgs(ptr)
					if len(faArgs) >= 1 {
						a := faArgs[0]
						fi := orig.Values[ptr].AuxInt
						if src, ok := ctx.singleFieldStoreSrc[fieldStoreKey{alloc: a, field: fi}]; ok && src != cur {
							cur = src
							continue
						}
						if ctx.fieldInitZeroAllocs != nil && ctx.fieldInitZeroAllocs[a] {
							return mir.NoValue, nil
						}
					}
				}
			}
			base := stripPtrBase(l, orig, ptr)
			if int(base) >= 0 && int(base) < len(orig.Values) {
				if ctx.immArgs != nil && ctx.immArgs[base] {
					return mir.NoValue, nil
				}
				if orig.Values[base].Op == mir.OpGlobalAddr {
					if g := l.findGlobal(orig.Values[base].AuxSym); g != nil && g.ReadOnly {
						return mir.NoValue, nil
					}
				}
			}
		}
		if len(curPath) == 0 {
			switch v.Op {
			case mir.OpFieldAddr, mir.OpPtrIndex, mir.OpUnsafeAdd:
				if len(args) >= 1 && args[0] != cur {
					cur = args[0]
					continue
				}
			case mir.OpSliceElemAddr:
				if len(args) >= 1 && args[0] != cur {
					a0 := args[0]
					td := l.typeDesc(orig.Values[a0].Type)
					if td != nil && (td.Kind == hir.TypeSlice || td.Kind == hir.TypeString) {
						cur = a0
						curPath = []int64{0}
						continue
					}
					cur = a0
					continue
				}
			case mir.OpUnsafeData:
				if len(args) >= 1 && args[0] != cur {
					a0 := args[0]
					td := l.typeDesc(orig.Values[a0].Type)
					if td != nil && (td.Kind == hir.TypeSlice || td.Kind == hir.TypeString) {
						cur = a0
						curPath = []int64{0}
						continue
					}
					cur = a0
					continue
				}
			case mir.OpConvert:
				if len(args) >= 1 && args[0] != cur {
					a0 := args[0]
					if l.isPtrKind(orig.Values[a0].Type) || orig.Values[a0].Op == mir.OpAlloc ||
						orig.Values[a0].Op == mir.OpHeapAlloc || orig.Values[a0].Op == mir.OpGlobalAddr ||
						orig.Values[a0].Op == mir.OpFieldAddr || orig.Values[a0].Op == mir.OpPtrIndex ||
						orig.Values[a0].Op == mir.OpUnsafeAdd || orig.Values[a0].Op == mir.OpUnsafeData {
						cur = a0
						continue
					}
				}
			}
		}
		switch v.Op {
		case mir.OpFieldExtract, mir.OpExtractTuple:
			if len(args) >= 1 && args[0] != cur {
				np := make([]int64, 1+len(curPath))
				np[0] = v.AuxInt
				copy(np[1:], curPath)
				cur = args[0]
				curPath = np
				continue
			}
		case mir.OpPackTuple:
			if len(curPath) >= 1 {
				fi := int(curPath[0])
				if fi >= 0 && fi < len(args) && args[fi] != cur {
					cur = args[fi]
					curPath = curPath[1:]
					continue
				}
			}
		}
		break
	}
	if int(cur) < 0 || int(cur) >= len(orig.Values) || isNonGCBaseOp(l, orig, cur) {
		return mir.NoValue, nil
	}
	return cur, curPath
}

func isAllNonGCOrBorrowed(l *opsLowerer, orig *mir.Func, vid mir.ValueID, path []int64, ctx rootUnwrapCtx, visited map[rootKey]bool) bool {
	cur, curPath := unwrapRootCore(l, orig, vid, path, ctx)
	if cur == mir.NoValue {
		return true
	}
	k := rootKey{vid: cur, path: formatFieldPath(curPath)}
	if visited[k] {
		return true
	}
	visited[k] = true
	v := &orig.Values[cur]
	args := orig.ValueArgs(cur)
	switch v.Op {
	case mir.OpSelect:
		if len(args) >= 3 {
			return isAllNonGCOrBorrowed(l, orig, args[1], curPath, ctx, visited) &&
				isAllNonGCOrBorrowed(l, orig, args[2], curPath, ctx, visited)
		}
	case mir.OpPhi:
		if (v.Flags&mir.FlagIsMem) != 0 || len(args) == 0 {
			return false
		}
		for _, a := range args {
			if !isAllNonGCOrBorrowed(l, orig, a, curPath, ctx, visited) {
				return false
			}
		}
		return true
	}
	return false
}

// unwrapHomogeneousBase checks whether an OpPhi or OpSelect value (cur, curPath)
// recursively derives every non-cycle, GC-relevant incoming operand from the
// EXACT SAME canonical base SSA value + field path (e.g. a loop-carried interior
// pointer phi(OpPtrIndex(slice.ptr, pc0), OpPtrIndex(slice.ptr, pc1)) -> slice.ptr).
// When all paths agree on one base that dominates cur, cur is provably kept alive
// by that already-rooted base object, eliminating redundant in-loop GC slot stores.
func unwrapHomogeneousBase(l *opsLowerer, orig *mir.Func, cur mir.ValueID, curPath []int64, ctx rootUnwrapCtx, idom []int, posOf []int) (mir.ValueID, []int64, bool) {
	if len(idom) == 0 {
		return mir.NoValue, nil, false
	}
	visited := make(map[rootKey]bool, 8)
	var visitedPhiBlks []int
	var visitedSels []mir.ValueID
	baseVid := mir.NoValue
	var basePath []int64
	var baseKey rootKey

	var walk func(vid mir.ValueID, path []int64) bool
	walk = func(vid mir.ValueID, path []int64) bool {
		c, cp := unwrapRootCore(l, orig, vid, path, ctx)
		if c == mir.NoValue {
			return true // non-GC / nil / caller-rooted branch adds no distinct GC object
		}
		k := rootKey{vid: c, path: formatFieldPath(cp)}
		if visited[k] {
			return true
		}
		visited[k] = true
		v := &orig.Values[c]
		args := orig.ValueArgs(c)
		switch v.Op {
		case mir.OpSelect:
			if len(args) < 3 {
				return false
			}
			visitedSels = append(visitedSels, c)
			return walk(args[1], cp) && walk(args[2], cp)
		case mir.OpPhi:
			if (v.Flags&mir.FlagIsMem) != 0 || len(args) == 0 {
				return false
			}
			visitedPhiBlks = append(visitedPhiBlks, int(v.Block))
			for _, a := range args {
				if !walk(a, cp) {
					return false
				}
			}
			return true
		default:
			if baseVid == mir.NoValue {
				baseVid = c
				basePath = cp
				baseKey = k
				return true
			}
			return k == baseKey
		}
	}

	if !walk(cur, curPath) || baseVid == mir.NoValue || baseVid == cur {
		return mir.NoValue, nil, false
	}
	baseBlk := int(orig.Values[baseVid].Block)
	curBlk := int(orig.Values[cur].Block)
	if !blockDominates(idom, baseBlk, curBlk) {
		return mir.NoValue, nil, false
	}
	if baseBlk == curBlk && (posOf == nil || posOf[baseVid] >= posOf[cur]) {
		return mir.NoValue, nil, false
	}
	// Soundness: baseVid MUST strictly dominate every traversed OpPhi block so it
	// cannot be defined inside or after a loop whose loop-carried phi was walked
	// (e.g. H = phi(nil, q); J = phi(q, H) where q is allocated inside the loop —
	// collapsing J to q would drop the previous iteration's GC root across GC!).
	for _, phiBlk := range visitedPhiBlks {
		if baseBlk == phiBlk || !blockDominates(idom, baseBlk, phiBlk) {
			return mir.NoValue, nil, false
		}
	}
	for _, selVid := range visitedSels {
		selBlk := int(orig.Values[selVid].Block)
		if !blockDominates(idom, baseBlk, selBlk) {
			return mir.NoValue, nil, false
		}
		if baseBlk == selBlk && (posOf == nil || posOf[baseVid] >= posOf[selVid]) {
			return mir.NoValue, nil, false
		}
	}
	return baseVid, basePath, true
}

// unwrapRoot peels structural aliases (OpFieldAddr, OpPtrIndex, OpSliceElemAddr,
// OpUnsafeAdd, OpUnsafeData, pointer OpConvert, OpFieldExtract, OpExtractTuple,
// OpPackTuple, OpLoad from non-escaping parameter/single-store allocas, immutable
// rooted args, constant globals, and all-non-GC or homogeneous-base OpSelect/OpPhi)
// back to their canonical dominating base SSA value + field path.
// Returns (mir.NoValue, nil) if the root is provably non-GC or caller-borrowed.
func unwrapRoot(l *opsLowerer, orig *mir.Func, vid mir.ValueID, path []int64, ctx rootUnwrapCtx, idom []int, posOf []int) (mir.ValueID, []int64) {
	cur, curPath := unwrapRootCore(l, orig, vid, path, ctx)
	if cur == mir.NoValue {
		return mir.NoValue, nil
	}
	op := orig.Values[cur].Op
	if op == mir.OpSelect || op == mir.OpPhi {
		if isAllNonGCOrBorrowed(l, orig, cur, curPath, ctx, make(map[rootKey]bool, 8)) {
			return mir.NoValue, nil
		}
		if baseVid, basePath, ok := unwrapHomogeneousBase(l, orig, cur, curPath, ctx, idom, posOf); ok {
			return baseVid, basePath
		}
	}
	return cur, curPath
}

func isAddrProducingOp(op mir.Op) bool {
	switch op {
	case mir.OpHeapAlloc, mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpPtrIndex, mir.OpUnsafeAdd, mir.OpUnsafeData:
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Prune unneeded ranged allocas (allocas never live across any safepoint)
// ---------------------------------------------------------------------------

func isAllocaNeededForGC(orig *mir.Func, allocVid mir.ValueID, isSafepoint []bool, blkOf []int, posOf []int) bool {
	nVals := len(orig.Values)
	nBlks := len(orig.Blocks)

	// Build transitive set of address-derived values from allocVid.
	derived := make(map[mir.ValueID]bool, 8)
	derived[allocVid] = true
	// Propagate forward through instructions in RPO/Value order (iterate to fixpoint in case of non-monotonic IDs).
	for changed := true; changed; {
		changed = false
		for bi := range orig.Blocks {
			for _, vid := range orig.Blocks[bi].Values {
				if derived[vid] {
					continue
				}
				v := &orig.Values[vid]
				switch v.Op {
				case mir.OpFieldAddr, mir.OpPtrIndex, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpConvert:
					args := orig.ValueArgs(vid)
					if len(args) >= 1 && derived[args[0]] {
						derived[vid] = true
						changed = true
					}
				}
			}
		}
	}

	type useKind uint8
	const (
		useRead  useKind = 1
		useWrite useKind = 2
		useRW    useKind = 3
	)
	type allocaUse struct {
		vid  mir.ValueID
		bi   int
		pos  int
		kind useKind
	}
	var uses []allocaUse
	for bi := range orig.Blocks {
		b := &orig.Blocks[bi]
		if b.RetVal != mir.NoValue && derived[b.RetVal] {
			return true
		}
		for pos, vid := range b.Values {
			v := &orig.Values[vid]
			if derived[vid] {
				continue
			}
			args := orig.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			usedAt := -1
			usedMulti := false
			for k := 0; k < nData; k++ {
				if derived[args[k]] {
					if usedAt >= 0 {
						usedMulti = true
					}
					usedAt = k
				}
			}
			if usedAt < 0 {
				continue
			}
			switch v.Op {
			case mir.OpLoad:
				if usedAt == 0 && !usedMulti {
					uses = append(uses, allocaUse{vid: vid, bi: bi, pos: pos, kind: useRead})
					continue
				}
				return true
			case mir.OpStore, mir.OpWriteBarrier:
				if usedAt == 0 && !usedMulti {
					uses = append(uses, allocaUse{vid: vid, bi: bi, pos: pos, kind: useWrite})
					continue
				}
				// Address stored as value -> escapes!
				return true
			case mir.OpIntrinsic:
				switch v.AuxSym {
				case "llgo2.memzero":
					if usedAt == 0 && !usedMulti {
						uses = append(uses, allocaUse{vid: vid, bi: bi, pos: pos, kind: useWrite})
						continue
					}
				case "llgo2.memcpy", "llgo2.memmove", "llgo2.wb_memmove":
					k := useKind(0)
					if len(args) >= 1 && derived[args[0]] {
						k |= useWrite
					}
					if len(args) >= 2 && derived[args[1]] {
						k |= useRead
					}
					if k != 0 {
						uses = append(uses, allocaUse{vid: vid, bi: bi, pos: pos, kind: k})
						continue
					}
				case "llgo2.memcmp":
					uses = append(uses, allocaUse{vid: vid, bi: bi, pos: pos, kind: useRead})
					continue
				case "llgo2.wb_ptr":
					if usedAt == 0 && !usedMulti {
						uses = append(uses, allocaUse{vid: vid, bi: bi, pos: pos, kind: useRead})
						continue
					}
				}
				return true
			case mir.OpCall, mir.OpForeignCall:
				if isSafepoint[vid] {
					return true
				}
				// Non-safepoint runtime/C call (e.g. memequal, memhash, memcpy):
				// conservatively treat as both read & write of the alloca at this point,
				// but not escaping beyond this call unless it stores the address.
				// Only trust known non-escaping non-safepoint calls.
				switch v.AuxSym {
				case "__llgo2_memclr", "__llgo2_memmove", "__llgo2_memequal", "__llgo2_copy",
					"__llgo2_gc_wb_ptr", "__llgo2_gc_wb_ptr_tls", "__llgo2_gc_wb_range",
					"runtime.memequal", "runtime.memequal0", "runtime.memequal8", "runtime.memequal16",
					"runtime.memequal32", "runtime.memequal64", "runtime.memequal128",
					"runtime.memhash", "runtime.memhash32", "runtime.memhash64",
					"runtime.memhashFallback", "runtime.memhash32Fallback", "runtime.memhash64Fallback",
					"runtime.aeshash", "runtime.aeshash32", "runtime.aeshash64",
					"internal/runtime/maps.memHashAES", "internal/runtime/maps.memHash32AES",
					"internal/runtime/maps.memHash64AES", "internal/runtime/maps.memHashFallback",
					"internal/runtime/maps.memHash32Fallback", "internal/runtime/maps.memHash64Fallback",
					"internal/runtime/maps.typedmemmove", "internal/runtime/maps.typedmemclr",
					"memcpy", "memmove", "memset", "memcmp", "bcmp", "bzero":
					uses = append(uses, allocaUse{vid: vid, bi: bi, pos: pos, kind: useRW})
					continue
				}
				return true
			default:
				// Any other use (OpPhi, OpSelect, OpPackTuple, OpMakeInterface, indirect call, etc.)
				// may escape or pass the address across a safepoint.
				return true
			}
		}
	}

	// Case 0: Unused alloca.
	if len(uses) == 0 {
		return false
	}

	// Case 1: All uses in a single BB with no safepoint between first write and last read.
	singleBB := uses[0].bi
	allSameBB := true
	minPos := uses[0].pos
	maxPos := uses[0].pos
	hasWrite := false
	hasRead := false
	for _, u := range uses {
		if u.bi != singleBB {
			allSameBB = false
			break
		}
		if u.pos < minPos {
			minPos = u.pos
		}
		if u.pos > maxPos {
			maxPos = u.pos
		}
		if (u.kind & useWrite) != 0 {
			hasWrite = true
		}
		if (u.kind & useRead) != 0 {
			hasRead = true
		}
	}
	if allSameBB {
		if !hasWrite || !hasRead {
			return false
		}
		vals := orig.Blocks[singleBB].Values
		for p := minPos; p <= maxPos; p++ {
			if isSafepoint[vals[p]] {
				return true
			}
		}
		return false
	}

	// Case 2: Multi-BB non-escaping alloca. Needed iff some safepoint is BOTH
	// reachable forward from a write AND can reach a read backward!
	bbHasWrite := make([]bool, nBlks)
	bbHasRead := make([]bool, nBlks)
	hasAnyWrite := false
	hasAnyRead := false
	useKindAt := make([]useKind, nVals)
	for _, u := range uses {
		useKindAt[u.vid] |= u.kind
		if (u.kind & useWrite) != 0 {
			bbHasWrite[u.bi] = true
			hasAnyWrite = true
		}
		if (u.kind & useRead) != 0 {
			bbHasRead[u.bi] = true
			hasAnyRead = true
		}
	}
	if !hasAnyWrite || !hasAnyRead {
		return false
	}

	// Forward reachability of "written" state across CFG.
	wIn := make([]bool, nBlks)
	wOut := make([]bool, nBlks)
	for changed := true; changed; {
		changed = false
		for bi := 0; bi < nBlks; bi++ {
			in := false
			for _, p := range orig.Blocks[bi].Preds {
				if int(p) < nBlks && wOut[p] {
					in = true
					break
				}
			}
			out := in || bbHasWrite[bi]
			if in != wIn[bi] || out != wOut[bi] {
				wIn[bi] = in
				wOut[bi] = out
				changed = true
			}
		}
	}
	// Backward reachability of "read" state across CFG.
	rIn := make([]bool, nBlks)
	rOut := make([]bool, nBlks)
	for changed := true; changed; {
		changed = false
		for bi := nBlks - 1; bi >= 0; bi-- {
			out := false
			for _, s := range orig.Blocks[bi].Succs {
				if int(s) < nBlks && rIn[s] {
					out = true
					break
				}
			}
			in := out || bbHasRead[bi]
			if in != rIn[bi] || out != rOut[bi] {
				rIn[bi] = in
				rOut[bi] = out
				changed = true
			}
		}
	}

	// Check each safepoint instruction: is it preceded by a write AND followed by a read?
	for bi := 0; bi < nBlks; bi++ {
		vals := orig.Blocks[bi].Values
		// Quick skip if block has neither incoming/local write nor outgoing/local read.
		if (!wIn[bi] && !bbHasWrite[bi]) || (!rOut[bi] && !bbHasRead[bi]) {
			continue
		}
		// Compute readAfter[pos] within block bi.
		hasSPHere := false
		for _, vid := range vals {
			if isSafepoint[vid] {
				hasSPHere = true
				break
			}
		}
		if !hasSPHere {
			continue
		}
		readAfter := make([]bool, len(vals))
		rCur := rOut[bi]
		for p := len(vals) - 1; p >= 0; p-- {
			readAfter[p] = rCur
			if (useKindAt[vals[p]] & useRead) != 0 {
				rCur = true
			}
		}
		wCur := wIn[bi]
		for p := 0; p < len(vals); p++ {
			vid := vals[p]
			if isSafepoint[vid] && wCur && readAfter[p] {
				return true
			}
			if (useKindAt[vid] & useWrite) != 0 {
				wCur = true
			}
		}
	}
	_ = blkOf
	_ = posOf
	return false
}

// ---------------------------------------------------------------------------
// Cooper-Harvey-Kennedy dominator tree over reachable blocks
// ---------------------------------------------------------------------------

func computeReachableDomTree(orig *mir.Func) (rpo []int, rpoIdx []int, idom []int) {
	return computeReachableDomTreeForced(orig, nil)
}

// computeReachableDomTreeForced computes RPO and immediate dominators for orig,
// optionally restricting blocks in `forced` to their statically known successor.
func computeReachableDomTreeForced(orig *mir.Func, forced map[int]mir.BlockID) (rpo []int, rpoIdx []int, idom []int) {
	nb := len(orig.Blocks)
	rpoIdx = make([]int, nb)
	idom = make([]int, nb)
	for i := 0; i < nb; i++ {
		rpoIdx[i] = -1
		idom[i] = -1
	}
	if nb == 0 {
		return nil, rpoIdx, idom
	}
	vis := make([]bool, nb)
	type frame struct {
		b   int
		idx int
	}
	stk := make([]frame, 0, nb)
	vis[0] = true
	stk = append(stk, frame{b: 0, idx: 0})
	var singleSucc [1]mir.BlockID
	for len(stk) > 0 {
		top := &stk[len(stk)-1]
		var succs []mir.BlockID
		if len(forced) > 0 {
			if fs, ok := forced[top.b]; ok {
				singleSucc[0] = fs
				succs = singleSucc[:]
			} else {
				succs = orig.Blocks[top.b].Succs
			}
		} else {
			succs = orig.Blocks[top.b].Succs
		}
		if top.idx < len(succs) {
			s := int(succs[top.idx])
			top.idx++
			if s >= 0 && s < nb && !vis[s] {
				vis[s] = true
				stk = append(stk, frame{b: s, idx: 0})
			}
		} else {
			rpo = append(rpo, top.b)
			stk = stk[:len(stk)-1]
		}
	}
	for i, j := 0, len(rpo)-1; i < j; i, j = i+1, j-1 {
		rpo[i], rpo[j] = rpo[j], rpo[i]
	}
	for idx, b := range rpo {
		rpoIdx[b] = idx
	}
	idom[0] = 0
	intersect := func(b1, b2 int) int {
		f1, f2 := b1, b2
		for f1 != f2 {
			for rpoIdx[f1] > rpoIdx[f2] {
				f1 = idom[f1]
			}
			for rpoIdx[f2] > rpoIdx[f1] {
				f2 = idom[f2]
			}
		}
		return f1
	}
	changed := true
	for changed {
		changed = false
		for i := 1; i < len(rpo); i++ {
			b := rpo[i]
			newIDom := -1
			for _, p := range orig.Blocks[b].Preds {
				pi := int(p)
				if pi < 0 || pi >= nb || idom[pi] < 0 {
					continue
				}
				if len(forced) > 0 {
					if fs, ok := forced[pi]; ok && int(fs) != b {
						continue
					}
				}
				if newIDom < 0 {
					newIDom = pi
				} else {
					newIDom = intersect(pi, newIDom)
				}
			}
			if newIDom >= 0 && idom[b] != newIDom {
				idom[b] = newIDom
				changed = true
			}
		}
	}
	return rpo, rpoIdx, idom
}

func blockDominates(idom []int, a, b int) bool {
	if a < 0 || b < 0 || a >= len(idom) || b >= len(idom) || idom[b] < 0 {
		return false
	}
	cur := b
	for cur != a {
		if cur == 0 || idom[cur] == cur || idom[cur] < 0 {
			return false
		}
		cur = idom[cur]
	}
	return true
}
