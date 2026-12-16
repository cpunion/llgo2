package lower

import (
	"math/bits"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// LowerGCShadow is an opt-in pure-Go 2B precise shadow-stack pass for non-LLVM
// backends (such as Kova and Pure-Go Tier-0) that need exact binary ABI
// compatibility with llgo2's runtime/c/rt_alloc_gc.c `llgo2_gc_frame` chain.
//
// It implements the core optimizations of backend/llvm/cshim_gc_precise.cpp in
// portable pure Go 1.20:
//   - Unit-level {normalSP, unwindSP} safepoint fixpoint honoring
//     FuncDecl.NoNormalSafepoint and backend.IsThrowOnlyRuntimeSym.
//   - Pruning unneeded ranged allocas (never live across any safepoint).
//   - Caller-rooted-args ABI (skipping OpParam in callees, rooting call args in callers),
//     structural alias unwrapping, Welsh-Powell interference graph coloring into
//     minimal K slots, and forward dead-slot nulling (zero false retention).
//   - Inline `tls->gc_frame` push/pop (reusing `$coro` param 0 `.tls` or cached
//     `llgo2.tls_ptr`, eliminating out-of-line `__llgo2_gc_push_kr` calls).
//   - Fast-path shrink-wrapping: one-shot `scopedPushPop`, general `lazyPush`,
//     and dominator-verified `sinkLazyStores` so hot fast paths pay zero GC
//     shadow-frame / TLS overhead.
//
// Exact C runtime ABI (runtime/c/rt_core.h, runtime/c/rt_sched_types.h):
//
//	struct llgo2_tls_state { llgo2_gc_frame* gc_frame; /* +0 */ ... };
//	struct llgo2_gc_range_root { void* base; uintptr_t ptrdata; uint64_t bitmap; };
//	struct llgo2_gc_frame {
//	    llgo2_gc_frame* prev;      // +0
//	    uint32_t        nslots;    // +ptrSize
//	    uint32_t        nranges;   // +ptrSize+4
//	    void*           slots[nslots];
//	    llgo2_gc_range_root ranges[nranges];
//	};
//
// LowerGCShadow is pure (does not mutate input unit) and idempotent.
func LowerGCShadow(unit *backend.Unit) *backend.Unit {
	if unit == nil || unit.GCShadowLowered {
		return unit
	}
	ti := computeTargetInfo(unit.Target)
	out := *unit
	if !ti.isNativeGoGC {
		out.GCShadowLowered = true
		return &out
	}
	out.Types = append([]hir.TypeDesc(nil), unit.Types...)
	out.TypeGC = append([]backend.TypeGCInfo(nil), unit.TypeGC...)
	out.Decls = append([]backend.FuncDecl(nil), unit.Decls...)
	out.Funcs = append([]*mir.Func(nil), unit.Funcs...)

	l := newOpsLowerer(&out, OpsOptions{})
	lowerGCShadowInPlace(l)
	return &out
}

func lowerGCShadowInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil || l.unit.GCShadowLowered {
		return
	}
	out := l.unit
	if !l.ti.isNativeGoGC {
		out.GCShadowLowered = true
		return
	}
	rangeRootTid := l.internStruct([]hir.TypeID{l.tidUnsafePtr, l.tidUintptr, l.tidU64})
	ptrPathsCache := make(map[hir.TypeID][][]int64, 64)
	spSum := buildUnitSafepointSummary(l, out)

	for i, fn := range out.Funcs {
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		decl := l.findDecl(fn.Name)
		if decl != nil && decl.Synthetic {
			continue
		}
		out.Funcs[i] = rewriteFuncGCShadow(l, fn, decl, rangeRootTid, ptrPathsCache, spSum)
	}

	out.GCShadowLowered = true
}

// ---------------------------------------------------------------------------
// Unit-level {normalSP, unwindSP} safepoint summary fixpoint
// ---------------------------------------------------------------------------

type gcSPFlags struct {
	normalSP bool // May GC-safepoint on a path that returns normally
	unwindSP bool // May GC-safepoint on any path (normal or panicking/unwinding)
}

type unitSafepointSummary struct {
	l       *opsLowerer
	fnFlags map[string]gcSPFlags
}

func buildUnitSafepointSummary(l *opsLowerer, unit *backend.Unit) *unitSafepointSummary {
	sum := &unitSafepointSummary{
		l:       l,
		fnFlags: make(map[string]gcSPFlags, len(unit.Funcs)),
	}
	type defEntry struct {
		fn   *mir.Func
		decl *backend.FuncDecl
	}
	defs := make([]defEntry, 0, len(unit.Funcs))
	for _, fn := range unit.Funcs {
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		decl := l.findDecl(fn.Name)
		if decl != nil && decl.Weak {
			continue
		}
		sum.fnFlags[fn.Name] = gcSPFlags{}
		defs = append(defs, defEntry{fn: fn, decl: decl})
	}
	changed := true
	for changed {
		changed = false
		for _, de := range defs {
			cur := sum.fnFlags[de.fn.Name]
			if cur.normalSP && cur.unwindSP {
				continue
			}
			hasEH := de.decl != nil && de.decl.EHUnwindBlock != 0
			for bi := range de.fn.Blocks {
				for _, vid := range de.fn.Blocks[bi].Values {
					cf := sum.classifyOp(&de.fn.Values[vid])
					if cf.unwindSP {
						cur.unwindSP = true
					}
					if cf.normalSP {
						cur.normalSP = true
					}
					if hasEH && cf.unwindSP {
						cur.normalSP = true
					}
					if cur.normalSP && cur.unwindSP {
						break
					}
				}
				if cur.normalSP && cur.unwindSP {
					break
				}
			}
			prev := sum.fnFlags[de.fn.Name]
			if cur != prev {
				sum.fnFlags[de.fn.Name] = cur
				changed = true
			}
		}
	}
	return sum
}

func (s *unitSafepointSummary) classifyOp(v *mir.Value) gcSPFlags {
	switch v.Op {
	case mir.OpCall, mir.OpForeignCall:
		sym := v.AuxSym
		if backend.IsNonSafepointRuntimeSym(sym) || isMathBitcastSym(sym) {
			return gcSPFlags{false, false}
		}
		if backend.IsThrowOnlyRuntimeSym(sym) {
			return gcSPFlags{false, true}
		}
		if s != nil && s.l != nil {
			if d := s.l.findDecl(sym); d != nil && d.NoNormalSafepoint {
				return gcSPFlags{false, true}
			}
		}
		if s != nil {
			if fl, ok := s.fnFlags[sym]; ok {
				return fl
			}
		}
		return gcSPFlags{true, true}
	case mir.OpCallClosure, mir.OpCallIndirect, mir.OpIfaceInvoke,
		mir.OpGoSpawn, mir.OpPreemptCheck, mir.OpCoroSuspend,
		mir.OpHeapAlloc, mir.OpSliceMake, mir.OpSliceAppend, mir.OpSliceAppendSlice,
		mir.OpMapMake, mir.OpMapGet, mir.OpMapSet, mir.OpMapDelete,
		mir.OpChanMake, mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect:
		return gcSPFlags{true, true}
	}
	return gcSPFlags{false, false}
}

func (s *unitSafepointSummary) isSafepointOp(v *mir.Value, hasEH bool) bool {
	cf := s.classifyOp(v)
	if hasEH {
		return cf.unwindSP
	}
	return cf.normalSP
}

func isSetjmpSym(sym string) bool {
	return sym == "_setjmp" || sym == "setjmp" || sym == "__llgo2_setjmp"
}

func isNoReturnThrowSym(sym string) bool {
	switch sym {
	case "__llgo2_panic_nil", "__llgo2_panic_bounds", "__llgo2_panic_bounds_u",
		"__llgo2_panic_slice_bounds", "__llgo2_panic_div0", "__llgo2_panic_divide",
		"__llgo2_panic_wrap", "__llgo2_panic_shift", "__llgo2_panic_type_assert",
		"__llgo2_panic_throw", "__llgo2_goexit", "internal/runtime/maps.fatal":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Pointer paths, structural unwrapping, and non-GC / borrowed root filtering
// ---------------------------------------------------------------------------

type shadowRangeRoot struct {
	allocOrigVid mir.ValueID
	ptrData      int64
	bitmap       uint64
	late         bool
}

type rootKey struct {
	vid  mir.ValueID
	path string // "" or comma-separated OpFieldExtract indices
}

type rootInfo struct {
	vid  mir.ValueID
	path []int64
}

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

func unwrapRootCore(l *opsLowerer, orig *mir.Func, vid mir.ValueID, path []int64, nonGCAlloc map[mir.ValueID]bool, singleStoreSrc map[mir.ValueID]mir.ValueID, immArgs map[mir.ValueID]bool) (mir.ValueID, []int64) {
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
			if nonGCAlloc != nil && nonGCAlloc[ptr] {
				return mir.NoValue, nil
			}
			if singleStoreSrc != nil {
				if src, ok := singleStoreSrc[ptr]; ok && src != cur {
					cur = src
					continue
				}
			}
			base := stripPtrBase(l, orig, ptr)
			if int(base) >= 0 && int(base) < len(orig.Values) {
				if immArgs != nil && immArgs[base] {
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

func isAllNonGCOrBorrowed(l *opsLowerer, orig *mir.Func, vid mir.ValueID, path []int64, nonGCAlloc map[mir.ValueID]bool, singleStoreSrc map[mir.ValueID]mir.ValueID, immArgs map[mir.ValueID]bool, visited map[rootKey]bool) bool {
	cur, curPath := unwrapRootCore(l, orig, vid, path, nonGCAlloc, singleStoreSrc, immArgs)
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
			return isAllNonGCOrBorrowed(l, orig, args[1], curPath, nonGCAlloc, singleStoreSrc, immArgs, visited) &&
				isAllNonGCOrBorrowed(l, orig, args[2], curPath, nonGCAlloc, singleStoreSrc, immArgs, visited)
		}
	case mir.OpPhi:
		if (v.Flags&mir.FlagIsMem) != 0 || len(args) == 0 {
			return false
		}
		for _, a := range args {
			if !isAllNonGCOrBorrowed(l, orig, a, curPath, nonGCAlloc, singleStoreSrc, immArgs, visited) {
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
func unwrapHomogeneousBase(l *opsLowerer, orig *mir.Func, cur mir.ValueID, curPath []int64, nonGCAlloc map[mir.ValueID]bool, singleStoreSrc map[mir.ValueID]mir.ValueID, immArgs map[mir.ValueID]bool, idom []int, posOf []int) (mir.ValueID, []int64, bool) {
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
		c, cp := unwrapRootCore(l, orig, vid, path, nonGCAlloc, singleStoreSrc, immArgs)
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
func unwrapRoot(l *opsLowerer, orig *mir.Func, vid mir.ValueID, path []int64, nonGCAlloc map[mir.ValueID]bool, singleStoreSrc map[mir.ValueID]mir.ValueID, immArgs map[mir.ValueID]bool, idom []int, posOf []int) (mir.ValueID, []int64) {
	cur, curPath := unwrapRootCore(l, orig, vid, path, nonGCAlloc, singleStoreSrc, immArgs)
	if cur == mir.NoValue {
		return mir.NoValue, nil
	}
	op := orig.Values[cur].Op
	if op == mir.OpSelect || op == mir.OpPhi {
		if isAllNonGCOrBorrowed(l, orig, cur, curPath, nonGCAlloc, singleStoreSrc, immArgs, make(map[rootKey]bool, 8)) {
			return mir.NoValue, nil
		}
		if baseVid, basePath, ok := unwrapHomogeneousBase(l, orig, cur, curPath, nonGCAlloc, singleStoreSrc, immArgs, idom, posOf); ok {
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
	for len(stk) > 0 {
		top := &stk[len(stk)-1]
		succs := orig.Blocks[top.b].Succs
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

// ---------------------------------------------------------------------------
// Main per-function GC shadow-stack lowering
// ---------------------------------------------------------------------------

func rewriteFuncGCShadow(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, rangeRootTid hir.TypeID, ptrPathsCache map[hir.TypeID][][]int64, spSum *unitSafepointSummary) *mir.Func {
	var ehUnwindBlk uint32
	if decl != nil {
		ehUnwindBlk = decl.EHUnwindBlock
	}
	hasEH := ehUnwindBlk != 0

	nVals := len(orig.Values)
	nBlks := len(orig.Blocks)
	blkOf := make([]int, nVals)
	posOf := make([]int, nVals)
	for i := 0; i < nVals; i++ {
		blkOf[i] = -1
		posOf[i] = -1
	}

	// Determine where in block 0 all leading OpAlloc / OpParam values end, and locate
	// `$coro` param 0 (`.tls`) if present.
	pushAfterIdx := 0
	b0 := &orig.Blocks[0]
	for idx, vid := range b0.Values {
		op := orig.Values[vid].Op
		if op == mir.OpInitMem || op == mir.OpParam || op == mir.OpAlloc {
			pushAfterIdx = idx + 1
			continue
		}
		break
	}
	inProlog := make(map[mir.ValueID]bool, pushAfterIdx)
	for _, vid := range b0.Values[:pushAfterIdx] {
		inProlog[vid] = true
	}

	var coroTlsOrigVid mir.ValueID = mir.NoValue
	isCoroFn := (orig.IsCoro || (decl != nil && decl.IsCoro)) && !l.ti.isWasm
	if isCoroFn {
		for _, vid := range b0.Values[:pushAfterIdx] {
			v := &orig.Values[vid]
			if v.Op == mir.OpParam && v.AuxInt == 0 && l.isPtrKind(v.Type) {
				coroTlsOrigVid = vid
				break
			}
		}
	}

	// 1. Identify safepoints, setjmp presence, and block/position maps.
	hasSafepoint := false
	callsSetjmp := false
	isSafepoint := make([]bool, nVals)
	var safepoints []mir.ValueID
	for bi := 0; bi < nBlks; bi++ {
		for pos, vid := range orig.Blocks[bi].Values {
			blkOf[vid] = bi
			posOf[vid] = pos
			v := &orig.Values[vid]
			if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isSetjmpSym(v.AuxSym) {
				callsSetjmp = true
			}
			if spSum.isSafepointOp(v, hasEH) {
				hasSafepoint = true
				isSafepoint[vid] = true
				safepoints = append(safepoints, vid)
			}
		}
	}
	if !hasSafepoint && !hasEH {
		return orig
	}

	// 1b. Analyze non-escaping local OpAlloc slots (especially unpromoted parameter
	//     copy allocas `alloc; store(a, param); load(a)` produced before backend
	//     mem2reg). Forwarding loads through entry single-store allocas and
	//     identifying immutable non-GC/caller-borrowed allocas avoids bogus shadow
	//     frames and redundant TLS lookups in wrappers like sync.(*Mutex).Unlock.
	nonGCAlloc := make(map[mir.ValueID]bool)
	singleStoreSrc := make(map[mir.ValueID]mir.ValueID)
	if hasSafepoint && !callsSetjmp {
		type allocStoreSite struct {
			bi  int
			pos int
			src mir.ValueID
		}
		isCandAlloc := make(map[mir.ValueID]bool)
		escapedAlloc := make(map[mir.ValueID]bool)
		allocStores := make(map[mir.ValueID][]allocStoreSite)
		allocLoadsInB0 := make(map[mir.ValueID][]int)
		for bi := 0; bi < nBlks; bi++ {
			for _, vid := range orig.Blocks[bi].Values {
				v := &orig.Values[vid]
				if v.Op != mir.OpAlloc || (v.Flags&mir.FlagNoGCRoot) != 0 {
					continue
				}
				if v.AuxSym == ".eh.catch" || v.AuxSym == ".panic.frame" ||
					v.AuxSym == ".coro.ret" || v.AuxSym == ".gc.frame" {
					continue
				}
				// Guard against giant pointer-bearing arrays/structs skipped by collectSSAPtrPaths.
				pd, _ := l.typeGC(v.Type)
				if pd > 0 && len(collectSSAPtrPaths(l, v.Type, ptrPathsCache)) == 0 {
					continue
				}
				isCandAlloc[vid] = true
			}
		}
		if len(isCandAlloc) > 0 {
			for bi := 0; bi < nBlks; bi++ {
				b := &orig.Blocks[bi]
				if b.RetVal != mir.NoValue && isCandAlloc[b.RetVal] {
					escapedAlloc[b.RetVal] = true
				}
				if b.Cond != mir.NoValue && isCandAlloc[b.Cond] {
					escapedAlloc[b.Cond] = true
				}
				for pos, vid := range b.Values {
					v := &orig.Values[vid]
					args := orig.ValueArgs(vid)
					nData := len(args)
					if v.Op.RequiresMem() && nData > 0 {
						nData--
					}
					for k := 0; k < nData; k++ {
						a := args[k]
						if !isCandAlloc[a] || escapedAlloc[a] {
							continue
						}
						if v.Op == mir.OpLoad && k == 0 && (v.Flags&mir.FlagVolatile) == 0 {
							if bi == 0 {
								allocLoadsInB0[a] = append(allocLoadsInB0[a], pos)
							}
							continue
						}
						if v.Op == mir.OpStore && k == 0 && (v.Flags&mir.FlagVolatile) == 0 && len(args) >= 2 && args[1] != a {
							allocStores[a] = append(allocStores[a], allocStoreSite{bi: bi, pos: pos, src: args[1]})
							continue
						}
						escapedAlloc[a] = true
					}
				}
			}
			b0HasPred := len(orig.Blocks[0].Preds) > 0
			for a := range isCandAlloc {
				if escapedAlloc[a] {
					continue
				}
				sts := allocStores[a]
				if len(sts) == 0 {
					nonGCAlloc[a] = true
					continue
				}
				if !b0HasPred && len(sts) == 1 && sts[0].bi == 0 {
					okOrder := true
					stPos := sts[0].pos
					for _, lp := range allocLoadsInB0[a] {
						if lp <= stPos {
							okOrder = false
							break
						}
					}
					if okOrder && blkOf[sts[0].src] == 0 && posOf[sts[0].src] < stPos {
						singleStoreSrc[a] = sts[0].src
					}
				}
			}
			immArgs := collectImmutableRootedArgs(l, orig, decl)
			// Fixpoint: mark unescaped allocas whose every stored value unwraps to non-GC / OpParam.
			valAllNonGC := func(valVid mir.ValueID) bool {
				if int(valVid) < 0 || int(valVid) >= nVals {
					return true
				}
				if isNonGCBaseOp(l, orig, valVid) {
					return true
				}
				vv := &orig.Values[valVid]
				if isAddrProducingOp(vv.Op) {
					b, _ := unwrapRoot(l, orig, valVid, nil, nonGCAlloc, singleStoreSrc, immArgs, nil, posOf)
					return b == mir.NoValue
				}
				paths := collectSSAPtrPaths(l, vv.Type, ptrPathsCache)
				for _, p := range paths {
					b, _ := unwrapRoot(l, orig, valVid, p, nonGCAlloc, singleStoreSrc, immArgs, nil, posOf)
					if b != mir.NoValue {
						return false
					}
				}
				return true
			}
			for changed := true; changed; {
				changed = false
				for a := range isCandAlloc {
					if escapedAlloc[a] || nonGCAlloc[a] {
						continue
					}
					allNon := true
					for _, st := range allocStores[a] {
						if !valAllNonGC(st.src) {
							allNon = false
							break
						}
					}
					if allNon {
						nonGCAlloc[a] = true
						changed = true
					}
				}
			}
		}
	}

	// 2. Collect surviving pointer-bearing OpAlloc range roots (skipping unneeded allocas).
	//    Block-0 OpAlloc range roots appearing after pushAfterIdx (commonly appended by
	//    mir/builder.go for locals declared in switch/if branches) have no data operands,
	//    so hoist them into block 0's prologue before emitEntrySetup when block 0 is not
	//    a loop header. This keeps lateRangeIdx empty and unlocks lazyPush / scopedPushPop
	//    and compact preserve_all __llgo2_gc_push_r1 / __llgo2_gc_push_nz_r1 helpers!
	var ranges []shadowRangeRoot
	lateRangeIdx := make(map[mir.ValueID]int)
	var hoistedB0Ranges []mir.ValueID
	hoistedB0RangeSet := make(map[mir.ValueID]bool)
	b0HasPred := len(orig.Blocks[0].Preds) > 0
	if hasSafepoint {
		for bi := 0; bi < nBlks; bi++ {
			for _, vid := range orig.Blocks[bi].Values {
				v := &orig.Values[vid]
				if v.Op != mir.OpAlloc || (v.Flags&mir.FlagNoGCRoot) != 0 {
					continue
				}
				if v.AuxSym == ".eh.catch" || v.AuxSym == ".panic.frame" ||
					v.AuxSym == ".coro.ret" || v.AuxSym == ".gc.frame" {
					continue
				}
				if nonGCAlloc[vid] {
					continue
				}
				if _, isSingle := singleStoreSrc[vid]; isSingle {
					continue
				}
				pd, bm := l.typeGC(v.Type)
				if pd <= 0 {
					continue
				}
				if !callsSetjmp && !isAllocaNeededForGC(orig, vid, isSafepoint, blkOf, posOf) {
					continue
				}
				isLate := bi != 0 || (b0HasPred && !inProlog[vid])
				if bi == 0 && !b0HasPred && !inProlog[vid] {
					hoistedB0Ranges = append(hoistedB0Ranges, vid)
					hoistedB0RangeSet[vid] = true
				}
				if isLate {
					lateRangeIdx[vid] = len(ranges)
				}
				ranges = append(ranges, shadowRangeRoot{
					allocOrigVid: vid,
					ptrData:      pd,
					bitmap:       bm,
					late:         isLate,
				})
			}
		}
	}
	rangeAllocSet := make(map[mir.ValueID]bool, len(ranges))
	for _, rr := range ranges {
		rangeAllocSet[rr.allocOrigVid] = true
	}

	// 3. Collect canonical unwrapped SSA roots (excluding non-GC and caller-rooted OpParams).
	_, _, fnIDom := computeReachableDomTree(orig)
	var roots []rootInfo
	rootMap := make(map[rootKey]int, 32)
	defRoots := make([][]int, nVals)
	useRoots := make([][]int, nVals)
	phiPredUses := make([][]int, nBlks)

	immArgs := collectImmutableRootedArgs(l, orig, decl)
	getOrAddRoot := func(vid mir.ValueID, path []int64) int {
		baseVid, basePath := unwrapRoot(l, orig, vid, path, nonGCAlloc, singleStoreSrc, immArgs, fnIDom, posOf)
		if baseVid == mir.NoValue {
			return -1
		}
		k := rootKey{vid: baseVid, path: formatFieldPath(basePath)}
		if id, ok := rootMap[k]; ok {
			return id
		}
		id := len(roots)
		pCopy := append([]int64(nil), basePath...)
		roots = append(roots, rootInfo{vid: baseVid, path: pCopy})
		rootMap[k] = id
		defRoots[baseVid] = append(defRoots[baseVid], id)
		return id
	}

	addUnique := func(dst *[]int, id int) {
		for _, x := range *dst {
			if x == id {
				return
			}
		}
		*dst = append(*dst, id)
	}

	collectValueRoots := func(vid mir.ValueID, dst *[]int) {
		if int(vid) < 0 || int(vid) >= nVals {
			return
		}
		v := &orig.Values[vid]
		if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
			return
		}
		if isNonGCBaseOp(l, orig, vid) {
			return
		}
		if isAddrProducingOp(v.Op) {
			if id := getOrAddRoot(vid, nil); id >= 0 {
				addUnique(dst, id)
			}
			return
		}
		paths := collectSSAPtrPaths(l, v.Type, ptrPathsCache)
		for _, p := range paths {
			if id := getOrAddRoot(vid, p); id >= 0 {
				addUnique(dst, id)
			}
		}
	}

	termUses := make([][]int, nBlks)
	if hasSafepoint {
		for bi := 0; bi < nBlks; bi++ {
			b := &orig.Blocks[bi]
			for _, vid := range b.Values {
				v := &orig.Values[vid]
				args := orig.ValueArgs(vid)
				if v.Op == mir.OpPhi {
					if (v.Flags & mir.FlagIsMem) != 0 {
						continue
					}
					for pi, pred := range b.Preds {
						if pi < len(args) && int(pred) < nBlks {
							collectValueRoots(args[pi], &phiPredUses[pred])
						}
					}
					continue
				}
				// Pointer -> uintptr conversion does not keep object alive per Go spec.
				if v.Op == mir.OpConvert && !l.isPtrKind(v.Type) && len(collectSSAPtrPaths(l, v.Type, ptrPathsCache)) == 0 {
					continue
				}
				nData := len(args)
				if v.Op.RequiresMem() && nData > 0 {
					nData--
				}
				for k := 0; k < nData; k++ {
					// OpCallIndirect args[0] is the target function code pointer
					// (loaded from static rodata itab/vtable), never a GC heap pointer.
					// OpCallClosure args[0] IS the heap closure env pointer and stays rooted.
					if v.Op == mir.OpCallIndirect && k == 0 {
						continue
					}
					collectValueRoots(args[k], &useRoots[vid])
				}
			}
			if b.Cond != mir.NoValue {
				collectValueRoots(b.Cond, &termUses[bi])
			}
			if b.RetVal != mir.NoValue {
				collectValueRoots(b.RetVal, &termUses[bi])
			}
		}
	}

	// 4. Backward liveness fixpoint over canonical roots (flat uint64 bitsets).
	numRoots := len(roots)
	words := (numRoots + 63) / 64
	activeRootMask := make([]uint64, words)
	liveAtSP := make(map[mir.ValueID][]uint64, len(safepoints))
	liveAfterDef := make(map[mir.ValueID][]uint64, numRoots)
	liveAfterPhis := make([][]uint64, nBlks)

	if hasSafepoint && numRoots > 0 {
		liveIn := make([]uint64, nBlks*words)
		liveOut := make([]uint64, nBlks*words)
		phiOut := make([]uint64, nBlks*words)
		for bi := 0; bi < nBlks; bi++ {
			for _, r := range phiPredUses[bi] {
				phiOut[bi*words+(r>>6)] |= uint64(1) << uint(r&63)
			}
		}

		cur := make([]uint64, words)
		for changed := true; changed; {
			changed = false
			for bi := nBlks - 1; bi >= 0; bi-- {
				b := &orig.Blocks[bi]
				outBase := bi * words
				outChanged := false
				for w := 0; w < words; w++ {
					nw := phiOut[outBase+w]
					for _, s := range b.Succs {
						if int(s) < nBlks {
							nw |= liveIn[int(s)*words+w]
						}
					}
					if nw != liveOut[outBase+w] {
						liveOut[outBase+w] = nw
						outChanged = true
					}
					cur[w] = nw
				}
				for _, r := range termUses[bi] {
					cur[r>>6] |= uint64(1) << uint(r&63)
				}
				for j := len(b.Values) - 1; j >= 0; j-- {
					vid := b.Values[j]
					if orig.Values[vid].Op == mir.OpPhi {
						for _, r := range defRoots[vid] {
							cur[r>>6] &^= uint64(1) << uint(r&63)
						}
						continue
					}
					for _, r := range defRoots[vid] {
						cur[r>>6] &^= uint64(1) << uint(r&63)
					}
					for _, r := range useRoots[vid] {
						cur[r>>6] |= uint64(1) << uint(r&63)
					}
				}
				inBase := bi * words
				inChanged := false
				for w := 0; w < words; w++ {
					if cur[w] != liveIn[inBase+w] {
						liveIn[inBase+w] = cur[w]
						inChanged = true
					}
				}
				if inChanged || outChanged {
					changed = true
				}
			}
		}

		// Exact backward replay: capture liveAtSP (including caller-rooted-args!)
		// and liveAfterDef / liveAfterPhis for sound interference coloring.
		for bi := 0; bi < nBlks; bi++ {
			b := &orig.Blocks[bi]
			copy(cur, liveOut[bi*words:(bi+1)*words])
			for _, r := range termUses[bi] {
				cur[r>>6] |= uint64(1) << uint(r&63)
			}
			for j := len(b.Values) - 1; j >= 0; j-- {
				vid := b.Values[j]
				if orig.Values[vid].Op == mir.OpPhi {
					continue
				}
				if len(defRoots[vid]) > 0 {
					snap := make([]uint64, words)
					copy(snap, cur)
					liveAfterDef[vid] = snap
				}
				for _, r := range defRoots[vid] {
					cur[r>>6] &^= uint64(1) << uint(r&63)
				}
				for _, r := range useRoots[vid] {
					cur[r>>6] |= uint64(1) << uint(r&63)
				}
				if isSafepoint[vid] {
					// Snapshot AFTER removing vid's return value and AFTER adding vid's
					// arguments -> guarantees caller roots all pointer arguments across vid!
					snap := make([]uint64, words)
					copy(snap, cur)
					liveAtSP[vid] = snap
					for w := 0; w < words; w++ {
						activeRootMask[w] |= snap[w]
					}
				}
			}
			snapPhis := make([]uint64, words)
			copy(snapPhis, cur)
			liveAfterPhis[bi] = snapPhis
		}
	}

	// 5. Compact active roots & Welsh-Powell interference graph coloring into K slots.
	var activeRoots []int
	rootToActive := make([]int, numRoots)
	for r := 0; r < numRoots; r++ {
		if (activeRootMask[r>>6] & (uint64(1) << uint(r&63))) != 0 {
			rootToActive[r] = len(activeRoots)
			activeRoots = append(activeRoots, r)
		} else {
			rootToActive[r] = -1
		}
	}
	numActive := len(activeRoots)

	needFrame := hasSafepoint && (numActive > 0 || len(ranges) > 0)
	if !needFrame && !hasEH {
		return orig
	}

	colorOfActive := make([]int, numActive)
	K := 0
	if numActive > 0 {
		aw := (numActive + 63) / 64
		adj := make([]uint64, numActive*aw)
		setEdge := func(a, b int) {
			if a == b {
				return
			}
			adj[a*aw+(b>>6)] |= uint64(1) << uint(b&63)
			adj[b*aw+(a>>6)] |= uint64(1) << uint(a&63)
		}
		var members []int
		addClique := func(bv []uint64) {
			members = members[:0]
			for w := 0; w < len(bv); w++ {
				bw := bv[w]
				for bw != 0 {
					tz := bits.TrailingZeros64(bw)
					bw &= bw - 1
					if ai := rootToActive[w*64+tz]; ai >= 0 {
						members = append(members, ai)
					}
				}
			}
			for i := 0; i < len(members); i++ {
				for j := i + 1; j < len(members); j++ {
					setEdge(members[i], members[j])
				}
			}
		}
		addStar := func(ai int, bv []uint64) {
			for w := 0; w < len(bv); w++ {
				bw := bv[w]
				for bw != 0 {
					tz := bits.TrailingZeros64(bw)
					bw &= bw - 1
					if bi := rootToActive[w*64+tz]; bi >= 0 && bi != ai {
						setEdge(ai, bi)
					}
				}
			}
		}
		for _, sp := range safepoints {
			if bv := liveAtSP[sp]; len(bv) > 0 {
				addClique(bv)
			}
		}
		for ai, r := range activeRoots {
			dv := roots[r].vid
			if orig.Values[dv].Op == mir.OpPhi {
				if bi := blkOf[dv]; bi >= 0 && len(liveAfterPhis[bi]) > 0 {
					addStar(ai, liveAfterPhis[bi])
				}
			} else if bv := liveAfterDef[dv]; len(bv) > 0 {
				addStar(ai, bv)
			}
		}

		deg := make([]int, numActive)
		orderV := make([]int, numActive)
		for i := 0; i < numActive; i++ {
			orderV[i] = i
			d := 0
			for w := 0; w < aw; w++ {
				d += bits.OnesCount64(adj[i*aw+w])
			}
			deg[i] = d
		}
		sort.Slice(orderV, func(i, j int) bool {
			if deg[orderV[i]] != deg[orderV[j]] {
				return deg[orderV[i]] > deg[orderV[j]]
			}
			return orderV[i] < orderV[j]
		})
		colored := make([]bool, numActive)
		for _, u := range orderV {
			used := make([]bool, K+1)
			for w := 0; w < aw; w++ {
				bw := adj[u*aw+w]
				for bw != 0 {
					tz := bits.TrailingZeros64(bw)
					bw &= bw - 1
					v := w*64 + tz
					if colored[v] {
						used[colorOfActive[v]] = true
					}
				}
			}
			c := 0
			for c < K && used[c] {
				c++
			}
			colorOfActive[u] = c
			colored[u] = true
			if c+1 > K {
				K = c + 1
			}
		}
	}

	type coloredExtract struct {
		rootID  int
		origVid mir.ValueID
		path    []int64
		slotIdx int
	}
	slotsByOrig := make(map[mir.ValueID][]coloredExtract, numActive)
	for ai, r := range activeRoots {
		ri := roots[r]
		ce := coloredExtract{
			rootID:  r,
			origVid: ri.vid,
			path:    ri.path,
			slotIdx: colorOfActive[ai],
		}
		slotsByOrig[ri.vid] = append(slotsByOrig[ri.vid], ce)
	}

	// Build activeSPSet (safepoints with R > 0 or >= 1 live active root).
	activeSPSet := make(map[mir.ValueID]bool, len(safepoints))
	liveColorsBySP := make(map[mir.ValueID][]uint64, len(safepoints))
	liveExtsBySP := make(map[mir.ValueID][]coloredExtract, len(safepoints))
	cWords := (K + 63) / 64
	if needFrame {
		for _, sp := range safepoints {
			bv := liveAtSP[sp]
			hasLive := len(ranges) > 0
			var lc []uint64
			var exts []coloredExtract
			if K > 0 && len(bv) > 0 {
				lc = make([]uint64, cWords)
				for w := 0; w < len(bv); w++ {
					bw := bv[w]
					for bw != 0 {
						tz := bits.TrailingZeros64(bw)
						bw &= bw - 1
						r := w*64 + tz
						if ai := rootToActive[r]; ai >= 0 {
							hasLive = true
							c := colorOfActive[ai]
							lc[c>>6] |= uint64(1) << uint(c&63)
							ri := roots[r]
							exts = append(exts, coloredExtract{
								rootID:  r,
								origVid: ri.vid,
								path:    ri.path,
								slotIdx: c,
							})
						}
					}
				}
			}
			if hasLive {
				activeSPSet[sp] = true
				liveColorsBySP[sp] = lc
				liveExtsBySP[sp] = exts
			}
		}
	}

	// 6. Fast-path shrink-wrapping analysis (lazyPush + scopedPushPop + sinkLazyStores).
	useLazyPush := false
	sinkLazyStores := false
	lazyNeedsSentinel := false
	scopedPushPop := make(map[mir.ValueID]bool)
	type lazySiteInfo struct {
		mayPushed  bool
		mustPushed bool
	}
	lazyPushAt := make(map[mir.ValueID]lazySiteInfo)
	retLazyInfo := make(map[int]lazySiteInfo)

	if needFrame && !hasEH && !callsSetjmp && len(lateRangeIdx) == 0 && len(activeSPSet) > 0 && K <= 32 {
		reachRPO, _, idom := computeReachableDomTree(orig)
		inReach := make([]bool, nBlks)
		for _, bi := range reachRPO {
			inReach[bi] = true
		}

		// Check if any TermReturn is reachable from block 0 with zero active safepoints.
		fastVis := make([]bool, nBlks)
		fastWL := []int{0}
		fastVis[0] = true
		hasFastPathRet := false
		for len(fastWL) > 0 && !hasFastPathRet {
			bi := fastWL[len(fastWL)-1]
			fastWL = fastWL[:len(fastWL)-1]
			hasAct := false
			for _, vid := range orig.Blocks[bi].Values {
				if activeSPSet[vid] {
					hasAct = true
					break
				}
			}
			if hasAct {
				continue
			}
			if orig.Blocks[bi].Term == mir.TermReturn {
				hasFastPathRet = true
				break
			}
			for _, s := range orig.Blocks[bi].Succs {
				si := int(s)
				if si >= 0 && si < nBlks && !fastVis[si] {
					fastVis[si] = true
					fastWL = append(fastWL, si)
				}
			}
		}

		if hasFastPathRet {
			mayIn := make([]bool, nBlks)
			mayOut := make([]bool, nBlks)
			mustIn := make([]bool, nBlks)
			mustOut := make([]bool, nBlks)
			bbHasSP := make([]bool, nBlks)

			runPushDataflow := func() {
				for _, bi := range reachRPO {
					mayIn[bi] = false
					mayOut[bi] = false
					mustIn[bi] = bi != 0
					mustOut[bi] = true
					has := false
					for _, vid := range orig.Blocks[bi].Values {
						if activeSPSet[vid] && !scopedPushPop[vid] {
							has = true
							break
						}
					}
					bbHasSP[bi] = has
				}
				for changed := true; changed; {
					changed = false
					for _, bi := range reachRPO {
						mi := false
						mui := bi != 0
						if bi != 0 {
							anyPred := false
							for _, p := range orig.Blocks[bi].Preds {
								pi := int(p)
								if pi < 0 || pi >= nBlks || !inReach[pi] {
									continue
								}
								anyPred = true
								if mayOut[pi] {
									mi = true
								}
								if !mustOut[pi] {
									mui = false
								}
							}
							if !anyPred {
								mui = false
							}
						}
						mo := mi || bbHasSP[bi]
						muo := mui || bbHasSP[bi]
						if mi != mayIn[bi] || mo != mayOut[bi] || mui != mustIn[bi] || muo != mustOut[bi] {
							mayIn[bi] = mi
							mayOut[bi] = mo
							mustIn[bi] = mui
							mustOut[bi] = muo
							changed = true
						}
					}
				}
			}
			runPushDataflow()

			// Compute natural loop blocks via idom so small functions with <= 4
			// cold non-loop safepoints (not in block 0) can use per-site scopedPushPop
			// with zero entry sentinel store, zero .gc.tls.lazy slot, and zero exit check.
			inLoop := make([]bool, nBlks)
			for _, bi := range reachRPO {
				for _, s := range orig.Blocks[bi].Succs {
					si := int(s)
					if si >= 0 && si < nBlks && inReach[si] && blockDominates(idom, si, bi) {
						inLoop[si] = true
						if !inLoop[bi] {
							inLoop[bi] = true
							lwl := []int{bi}
							for len(lwl) > 0 {
								cur := lwl[len(lwl)-1]
								lwl = lwl[:len(lwl)-1]
								for _, p := range orig.Blocks[cur].Preds {
									pi := int(p)
									if pi >= 0 && pi < nBlks && inReach[pi] && !inLoop[pi] {
										inLoop[pi] = true
										lwl = append(lwl, pi)
									}
								}
							}
						}
					}
				}
			}
			anySPInLoop := false
			allSmallAcyclicEligible := !bbHasSP[0] && len(activeSPSet) <= 4
			for sp := range activeSPSet {
				if sb := blkOf[sp]; sb >= 0 && sb < nBlks && inLoop[sb] {
					anySPInLoop = true
					allSmallAcyclicEligible = false
					break
				}
				v := &orig.Values[sp]
				if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym) {
					allSmallAcyclicEligible = false
				}
			}
			if allSmallAcyclicEligible && !anySPInLoop {
				for sp := range activeSPSet {
					scopedPushPop[sp] = true
				}
			} else {
				// Detect one-shot terminal cold safepoints (mayIn == 0, 1 active SP in BB,
				// zero active SPs reachable after BB, not noreturn throw).
				futIn := make([]bool, nBlks)
				futOut := make([]bool, nBlks)
				for changed := true; changed; {
					changed = false
					for idx := len(reachRPO) - 1; idx >= 0; idx-- {
						bi := reachRPO[idx]
						fo := false
						for _, s := range orig.Blocks[bi].Succs {
							si := int(s)
							if si >= 0 && si < nBlks && inReach[si] && futIn[si] {
								fo = true
								break
							}
						}
						fi := fo || bbHasSP[bi]
						if fo != futOut[bi] || fi != futIn[bi] {
							futOut[bi] = fo
							futIn[bi] = fi
							changed = true
						}
					}
				}
				for _, bi := range reachRPO {
					if mayIn[bi] || !bbHasSP[bi] || futOut[bi] {
						continue
					}
					var onlySP mir.ValueID = mir.NoValue
					cnt := 0
					for _, vid := range orig.Blocks[bi].Values {
						if activeSPSet[vid] {
							onlySP = vid
							cnt++
						}
					}
					if cnt == 1 && onlySP != mir.NoValue {
						v := &orig.Values[onlySP]
						if !((v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym)) {
							scopedPushPop[onlySP] = true
						}
					}
				}
			}
			if len(scopedPushPop) > 0 {
				runPushDataflow()
			}

			// Count lazy push sites & record per-site and per-return push states.
			lazySites := 0
			for _, bi := range reachRPO {
				curMay := mayIn[bi]
				curMust := mustIn[bi]
				for _, vid := range orig.Blocks[bi].Values {
					if scopedPushPop[vid] {
						lazyPushAt[vid] = lazySiteInfo{mayPushed: false, mustPushed: false}
						lazySites++
					} else if activeSPSet[vid] {
						if !curMust {
							lazyPushAt[vid] = lazySiteInfo{mayPushed: curMay, mustPushed: curMust}
							lazySites++
						}
						curMay = true
						curMust = true
					}
				}
				if orig.Blocks[bi].Term == mir.TermReturn {
					retLazyInfo[bi] = lazySiteInfo{mayPushed: curMay, mustPushed: curMust}
				}
			}

			if lazySites >= 1 && lazySites <= 32 {
				// Avoid sentinel-check overhead inside hot multi-safepoint loops.
				anyMayPInCycle := false
				if K > 4 && len(activeSPSet) >= 6 {
					for sp, info := range lazyPushAt {
						if !info.mayPushed {
							continue
						}
						startBB := blkOf[sp]
						cvis := make([]bool, nBlks)
						cwl := []int{}
						for _, s := range orig.Blocks[startBB].Succs {
							si := int(s)
							if si == startBB {
								anyMayPInCycle = true
								break
							}
							if si >= 0 && si < nBlks && !cvis[si] {
								cvis[si] = true
								cwl = append(cwl, si)
							}
						}
						for len(cwl) > 0 && !anyMayPInCycle {
							cur := cwl[len(cwl)-1]
							cwl = cwl[:len(cwl)-1]
							for _, s := range orig.Blocks[cur].Succs {
								si := int(s)
								if si == startBB {
									anyMayPInCycle = true
									break
								}
								if si >= 0 && si < nBlks && !cvis[si] {
									cvis[si] = true
									cwl = append(cwl, si)
								}
							}
						}
						if anyMayPInCycle {
							break
						}
					}
				}
				if !anyMayPInCycle {
					useLazyPush = true
				}
			}

			// Verify whether all live SSA roots at every active safepoint strictly dominate
			// that safepoint -> enables sinkLazyStores (zero fast-path slot stores!).
			if useLazyPush && len(activeSPSet) <= 32 {
				allDom := true
				for sp := range activeSPSet {
					spBB := blkOf[sp]
					if spBB < 0 || !inReach[spBB] {
						continue
					}
					for _, ex := range liveExtsBySP[sp] {
						defBB := blkOf[ex.origVid]
						if defBB < 0 {
							allDom = false
							break
						}
						if defBB == spBB {
							if posOf[ex.origVid] >= posOf[sp] {
								allDom = false
								break
							}
						} else if !blockDominates(idom, defBB, spBB) {
							allDom = false
							break
						}
					}
					if !allDom {
						break
					}
				}
				if allDom {
					sinkLazyStores = true
				}
			}
			if useLazyPush && K > 6 && !sinkLazyStores {
				useLazyPush = false
			}
			if !useLazyPush {
				sinkLazyStores = false
				lazyNeedsSentinel = false
				for k := range scopedPushPop {
					delete(scopedPushPop, k)
				}
				for k := range lazyPushAt {
					delete(lazyPushAt, k)
				}
				for k := range retLazyInfo {
					delete(retLazyInfo, k)
				}
			} else {
				for _, info := range lazyPushAt {
					if info.mayPushed {
						lazyNeedsSentinel = true
						break
					}
				}
				if !lazyNeedsSentinel {
					for _, info := range retLazyInfo {
						if info.mayPushed && !info.mustPushed {
							lazyNeedsSentinel = true
							break
						}
					}
				}
			}
		}
	}

	// 7. Forward dirty-slot analysis for zero-false-retention dead-slot nulling.
	nullSlotsBefore := make(map[mir.ValueID][]uint64)
	if needFrame && K > 0 {
		dirtyIn := make([]uint64, nBlks*cWords)
		dirtyOut := make([]uint64, nBlks*cWords)
		if !sinkLazyStores {
			// Def-site stores dirty slot colors at each defining instruction / phi.
			phiDirty := make([]uint64, nBlks*cWords)
			for bi := 0; bi < nBlks; bi++ {
				for _, vid := range orig.Blocks[bi].Values {
					if orig.Values[vid].Op != mir.OpPhi {
						break
					}
					for _, ex := range slotsByOrig[vid] {
						phiDirty[bi*cWords+(ex.slotIdx>>6)] |= uint64(1) << uint(ex.slotIdx&63)
					}
				}
			}
			cur := make([]uint64, cWords)
			for changed := true; changed; {
				changed = false
				for bi := 0; bi < nBlks; bi++ {
					for w := 0; w < cWords; w++ {
						inW := uint64(0)
						if bi != 0 {
							for _, p := range orig.Blocks[bi].Preds {
								if int(p) < nBlks {
									inW |= dirtyOut[int(p)*cWords+w]
								}
							}
						}
						dirtyIn[bi*cWords+w] = inW
						cur[w] = inW | phiDirty[bi*cWords+w]
					}
					for _, vid := range orig.Blocks[bi].Values {
						v := &orig.Values[vid]
						if v.Op == mir.OpPhi {
							continue
						}
						if activeSPSet[vid] && !((v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym)) {
							lc := liveColorsBySP[vid]
							for w := 0; w < cWords; w++ {
								if len(lc) > w {
									cur[w] &= lc[w]
								} else {
									cur[w] = 0
								}
							}
						}
						for _, ex := range slotsByOrig[vid] {
							cur[ex.slotIdx>>6] |= uint64(1) << uint(ex.slotIdx&63)
						}
					}
					for w := 0; w < cWords; w++ {
						if cur[w] != dirtyOut[bi*cWords+w] {
							dirtyOut[bi*cWords+w] = cur[w]
							changed = true
						}
					}
				}
			}
			for bi := 0; bi < nBlks; bi++ {
				for w := 0; w < cWords; w++ {
					cur[w] = dirtyIn[bi*cWords+w] | phiDirty[bi*cWords+w]
				}
				for _, vid := range orig.Blocks[bi].Values {
					v := &orig.Values[vid]
					if v.Op == mir.OpPhi {
						continue
					}
					if activeSPSet[vid] && !((v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym)) {
						lc := liveColorsBySP[vid]
						var toNull []uint64
						for w := 0; w < cWords; w++ {
							lw := uint64(0)
							if len(lc) > w {
								lw = lc[w]
							}
							nw := cur[w] &^ lw
							if nw != 0 {
								if toNull == nil {
									toNull = make([]uint64, cWords)
								}
								toNull[w] = nw
							}
							cur[w] &= lw
						}
						if toNull != nil {
							nullSlotsBefore[vid] = toNull
						}
					}
					for _, ex := range slotsByOrig[vid] {
						cur[ex.slotIdx>>6] |= uint64(1) << uint(ex.slotIdx&63)
					}
				}
			}
		} else {
			// Under sinkLazyStores, only non-scoped active safepoints dirty liveColorsBySP[sp].
			cur := make([]uint64, cWords)
			for changed := true; changed; {
				changed = false
				for bi := 0; bi < nBlks; bi++ {
					for w := 0; w < cWords; w++ {
						inW := uint64(0)
						if bi != 0 {
							for _, p := range orig.Blocks[bi].Preds {
								if int(p) < nBlks {
									inW |= dirtyOut[int(p)*cWords+w]
								}
							}
						}
						dirtyIn[bi*cWords+w] = inW
						cur[w] = inW
					}
					for _, vid := range orig.Blocks[bi].Values {
						if !activeSPSet[vid] || scopedPushPop[vid] {
							continue
						}
						lc := liveColorsBySP[vid]
						for w := 0; w < cWords; w++ {
							if len(lc) > w {
								cur[w] = lc[w]
							} else {
								cur[w] = 0
							}
						}
					}
					for w := 0; w < cWords; w++ {
						if cur[w] != dirtyOut[bi*cWords+w] {
							dirtyOut[bi*cWords+w] = cur[w]
							changed = true
						}
					}
				}
			}
			for bi := 0; bi < nBlks; bi++ {
				for w := 0; w < cWords; w++ {
					cur[w] = dirtyIn[bi*cWords+w]
				}
				for _, vid := range orig.Blocks[bi].Values {
					if !activeSPSet[vid] || scopedPushPop[vid] {
						continue
					}
					lc := liveColorsBySP[vid]
					var toNull []uint64
					for w := 0; w < cWords; w++ {
						lw := uint64(0)
						if len(lc) > w {
							lw = lc[w]
						}
						nw := cur[w] &^ lw
						if nw != 0 {
							if toNull == nil {
								toNull = make([]uint64, cWords)
							}
							toNull[w] = nw
						}
						cur[w] = lw
					}
					if toNull != nil {
						nullSlotsBefore[vid] = toNull
					}
				}
			}
		}
	}

	// 8. Build exact llgo2_gc_frame layout type:
	//    { ptr prev, u32 nslots, u32 nranges, [K]ptr, [R]{ptr, uintptr, u64} }
	var frameTid hir.TypeID
	var slotsFieldIdx, rangesFieldIdx int64 = -1, -1
	if needFrame {
		fields := []hir.TypeID{l.tidUnsafePtr, l.tidU32, l.tidU32}
		if K > 0 {
			slotsFieldIdx = int64(len(fields))
			fields = append(fields, l.internArray(l.tidUnsafePtr, int64(K)))
		}
		if len(ranges) > 0 {
			rangesFieldIdx = int64(len(fields))
			fields = append(fields, l.internArray(rangeRootTid, int64(len(ranges))))
		}
		frameTid = l.internStruct(fields)
	}

	// 9. Rewrite function with inline tls->gc_frame push/pop & optional shrink-wrapping.
	rw := newFuncRewriter(l, orig, decl, false)
	var frameAlloca mir.ValueID = mir.NoValue
	var gcSlotPtr mir.ValueID = mir.NoValue
	var lpadGcSlotAlloca mir.ValueID = mir.NoValue
	var lazyTlsAlloca mir.ValueID = mir.NoValue
	var savedTopNoFrame mir.ValueID = mir.NoValue
	var savedTopAlloca mir.ValueID = mir.NoValue
	pushedEntry := false

	hasNonScopedLazy := false
	if useLazyPush {
		for sp := range lazyPushAt {
			if !scopedPushPop[sp] {
				hasNonScopedLazy = true
				break
			}
		}
	}

	getCoroTlsNew := func() mir.ValueID {
		if coroTlsOrigVid != mir.NoValue && rw.valMap[coroTlsOrigVid] != mir.NoValue {
			return rw.valMap[coroTlsOrigVid]
		}
		return mir.NoValue
	}

	emitAcquireTls := func() mir.ValueID {
		if ct := getCoroTlsNew(); ct != mir.NoValue {
			return ct
		}
		return rw.emitIntrinsic("llgo2.tls_ptr", l.tidUnsafePtr)
	}

	emitLoadTlsForPop := func() mir.ValueID {
		if ct := getCoroTlsNew(); ct != mir.NoValue {
			return ct
		}
		if useLazyPush && lazyTlsAlloca != mir.NoValue {
			return rw.emitLoad(lazyTlsAlloca, l.tidUnsafePtr)
		}
		if lpadGcSlotAlloca != mir.NoValue {
			return rw.emit(mir.OpLoad, l.tidUnsafePtr, 0, "", mir.FlagVolatile, lpadGcSlotAlloca, rw.curMem)
		}
		return gcSlotPtr
	}

	emitStoreSlotVal := func(slotIdx int, ptrVal mir.ValueID) {
		slotsArrPtr := rw.emitFieldAddr(frameAlloca, slotsFieldIdx, frameTid)
		slotPtr := rw.emitPtrIndex(slotsArrPtr, rw.emitConstInt(l.tidInt, int64(slotIdx)), l.tidUnsafePtr)
		rw.emitStore(slotPtr, ptrVal)
	}

	emitStoreExtract := func(ex coloredExtract, newVal mir.ValueID) {
		pv := newVal
		curTid := orig.Values[ex.origVid].Type
		for _, fi := range ex.path {
			var nextTid hir.TypeID = l.tidUnsafePtr
			if td := l.typeDesc(curTid); td != nil {
				switch td.Kind {
				case hir.TypeStruct, hir.TypeTuple:
					if int(fi) < len(td.Fields) {
						nextTid = td.Fields[fi].Type
					}
				case hir.TypeArray:
					nextTid = td.Elem
				}
			}
			pv = rw.emitFieldExtract(pv, fi, nextTid)
			curTid = nextTid
		}
		emitStoreSlotVal(ex.slotIdx, pv)
	}

	emitZeroSlots := func(skipMask []uint64) {
		if K <= 0 {
			return
		}
		if len(skipMask) == 0 && K > 6 {
			slotsArrPtr := rw.emitFieldAddr(frameAlloca, slotsFieldIdx, frameTid)
			szV := rw.emitConstInt(l.tidI64, int64(K)*l.ti.ptrSize)
			alV := rw.emitConstInt(l.tidI64, l.ti.ptrSize)
			rw.emitIntrinsic("llgo2.memzero", l.tidVoid, slotsArrPtr, szV, alV)
			return
		}
		nilP := rw.emitConstNil(l.tidUnsafePtr)
		for c := 0; c < K; c++ {
			if len(skipMask) > (c>>6) && (skipMask[c>>6]&(uint64(1)<<uint(c&63))) != 0 {
				continue
			}
			emitStoreSlotVal(c, nilP)
		}
	}

	emitStoreRange := func(ri int, basePtr mir.ValueID, pd int64, bm uint64) {
		rangesArrPtr := rw.emitFieldAddr(frameAlloca, rangesFieldIdx, frameTid)
		rPtr := rw.emitPtrIndex(rangesArrPtr, rw.emitConstInt(l.tidInt, int64(ri)), rangeRootTid)
		rw.emitStore(rw.emitFieldAddr(rPtr, 0, rangeRootTid), basePtr)
		rw.emitStore(rw.emitFieldAddr(rPtr, 1, rangeRootTid), rw.emitConstInt(l.tidUintptr, pd))
		rw.emitStore(rw.emitFieldAddr(rPtr, 2, rangeRootTid), rw.emitConstInt(l.tidU64, int64(bm)))
	}

	emitFillRanges := func() {
		for ri, rr := range ranges {
			if rr.late {
				emitStoreRange(ri, rw.emitConstNil(l.tidUnsafePtr), 0, 0)
			} else {
				emitStoreRange(ri, rw.dataArg(rr.allocOrigVid), rr.ptrData, rr.bitmap)
			}
		}
	}

	emitSentinelPtr := func() mir.ValueID {
		one := rw.emitConstInt(l.tidUintptr, 1)
		return rw.emit(mir.OpConvert, l.tidUnsafePtr, 0, "", 0, one)
	}

	// Inline `tls->gc_frame` link:
	//   prev = *tls; frame.prev = prev; frame.nslots = K; frame.nranges = R;
	//   [zero slots]; [fill ranges]; *tls = &frame
	emitInlinePush := func(zeroSlots bool, skipZeroMask []uint64) mir.ValueID {
		tlsP := emitAcquireTls()
		prev := rw.emitLoad(tlsP, l.tidUnsafePtr)
		rw.emitStore(frameAlloca, prev)
		rw.emitStore(rw.emitFieldAddr(frameAlloca, 1, frameTid), rw.emitConstInt(l.tidU32, int64(K)))
		rw.emitStore(rw.emitFieldAddr(frameAlloca, 2, frameTid), rw.emitConstInt(l.tidU32, int64(len(ranges))))
		if zeroSlots && K > 0 {
			emitZeroSlots(skipZeroMask)
		}
		if len(ranges) > 0 {
			emitFillRanges()
		}
		rw.emitStore(tlsP, frameAlloca)
		return tlsP
	}

	nonScopedLazyCount := 0
	if useLazyPush {
		for sp := range lazyPushAt {
			if !scopedPushPop[sp] {
				nonScopedLazyCount++
			}
		}
	}
	multiLazySites := nonScopedLazyCount >= 2

	// Compact preserve_all runtime push helper (__llgo2_gc_push1..4, __llgo2_gc_push_r1,
	// __llgo2_gc_push_nz, __llgo2_gc_push_nz_r1) matching cshim_gc_precise.cpp:
	// replaces 8-14 inline header/zero/range/link instructions with a single
	// preserve_all call returning &__llgo2_tls.gc_frame.
	// Disabled for $coro (already has free param 0 .tls), EH/setjmp functions,
	// late ranges, >1 range root, or multi-site non-scoped lazyPush functions with
	// small zero-free / K<=4 pushes (where hoisting one entry __llgo2_tls_ptr() +
	// 4-insn inline link avoids N separate _tlv_get_addr calls while keeping cold-only
	// scopedPushPop hot paths 100% TLS-free).
	emitPushFrame := func(zeroSlots bool, skipZeroMask []uint64) mir.ValueID {
		if getCoroTlsNew() == mir.NoValue && !hasEH && !callsSetjmp &&
			!l.ti.isWasm && !l.ti.isEmbedded && l.ti.ptrSize == 8 &&
			len(lateRangeIdx) == 0 && len(skipZeroMask) == 0 &&
			!(multiLazySites && (!zeroSlots || K <= 4)) {
			if zeroSlots {
				if len(ranges) == 0 && K >= 1 && K <= 4 {
					var sym string
					switch K {
					case 1:
						sym = "__llgo2_gc_push1"
					case 2:
						sym = "__llgo2_gc_push2"
					case 3:
						sym = "__llgo2_gc_push3"
					case 4:
						sym = "__llgo2_gc_push4"
					}
					l.ensureExternDecl(sym, []hir.TypeID{l.tidUnsafePtr}, []hir.TypeID{l.tidUnsafePtr})
					return rw.emitCall(sym, l.tidUnsafePtr, frameAlloca)
				}
				if len(ranges) == 1 && ranges[0].ptrData < (int64(1)<<32) {
					rr := ranges[0]
					kpd := int64(uint64(uint32(K)) | (uint64(uint32(rr.ptrData)) << 32))
					l.ensureExternDecl("__llgo2_gc_push_r1", []hir.TypeID{l.tidUnsafePtr, l.tidU64, l.tidUnsafePtr, l.tidU64}, []hir.TypeID{l.tidUnsafePtr})
					return rw.emitCall("__llgo2_gc_push_r1", l.tidUnsafePtr, frameAlloca, rw.emitConstInt(l.tidU64, kpd), rw.dataArg(rr.allocOrigVid), rw.emitConstInt(l.tidU64, int64(rr.bitmap)))
				}
			} else {
				if len(ranges) == 0 {
					kr := int64(uint64(uint32(K)))
					l.ensureExternDecl("__llgo2_gc_push_nz", []hir.TypeID{l.tidUnsafePtr, l.tidU64}, []hir.TypeID{l.tidUnsafePtr})
					return rw.emitCall("__llgo2_gc_push_nz", l.tidUnsafePtr, frameAlloca, rw.emitConstInt(l.tidU64, kr))
				}
				if len(ranges) == 1 && ranges[0].ptrData < (int64(1)<<32) {
					rr := ranges[0]
					kpd := int64(uint64(uint32(K)) | (uint64(uint32(rr.ptrData)) << 32))
					l.ensureExternDecl("__llgo2_gc_push_nz_r1", []hir.TypeID{l.tidUnsafePtr, l.tidU64, l.tidUnsafePtr, l.tidU64}, []hir.TypeID{l.tidUnsafePtr})
					return rw.emitCall("__llgo2_gc_push_nz_r1", l.tidUnsafePtr, frameAlloca, rw.emitConstInt(l.tidU64, kpd), rw.dataArg(rr.allocOrigVid), rw.emitConstInt(l.tidU64, int64(rr.bitmap)))
				}
			}
		}
		return emitInlinePush(zeroSlots, skipZeroMask)
	}

	emitInlinePop := func(tlsP mir.ValueID) {
		prev := rw.emitLoad(frameAlloca, l.tidUnsafePtr)
		rw.emitStore(tlsP, prev)
	}

	var lastPrologMemOrig mir.ValueID = mir.NoValue
	for _, vid := range b0.Values[:pushAfterIdx] {
		ov := &orig.Values[vid]
		if ov.Op.ProducesMem() || (ov.Flags&mir.FlagIsMem) != 0 {
			lastPrologMemOrig = vid
		}
	}

	emitEntrySetup := func() {
		if pushedEntry {
			return
		}
		pushedEntry = true
		if needFrame {
			for _, avID := range hoistedB0Ranges {
				av := &orig.Values[avID]
				hoisted := rw.emit(mir.OpAlloc, av.Type, av.AuxInt, av.AuxSym, av.Flags&^mir.FlagNoZeroInit, rw.curMem)
				rw.valMap[avID] = hoisted
			}
			frameAlloca = rw.emitEntryAllocaFlags(frameTid, l.ti.ptrSize, ".gc.frame", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
			if useLazyPush {
				if getCoroTlsNew() == mir.NoValue && hasNonScopedLazy {
					lazyTlsAlloca = rw.emitEntryAllocaFlags(l.tidUnsafePtr, l.ti.ptrSize, ".gc.tls.lazy", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
				}
				if sinkLazyStores {
					if lazyNeedsSentinel {
						rw.emitStore(frameAlloca, emitSentinelPtr())
					}
				} else {
					if lazyNeedsSentinel {
						rw.emitStore(frameAlloca, emitSentinelPtr())
					}
					emitZeroSlots(nil)
				}
			} else {
				gcSlotPtr = emitPushFrame(true, nil)
				if hasEH || callsSetjmp {
					lpadGcSlotAlloca = rw.emitEntryAllocaFlags(l.tidUnsafePtr, l.ti.ptrSize, ".gc.tls.eh", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
					rw.emit(mir.OpStore, l.tidVoid, 0, "", mir.FlagVolatile, lpadGcSlotAlloca, gcSlotPtr, rw.curMem)
				}
			}
		} else if hasEH {
			tlsP := emitAcquireTls()
			savedTopNoFrame = rw.emitLoad(tlsP, l.tidUnsafePtr)
			savedTopAlloca = rw.emitEntryAllocaFlags(l.tidUnsafePtr, l.ti.ptrSize, ".gc.top.eh", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
			rw.emit(mir.OpStore, l.tidVoid, 0, "", mir.FlagVolatile, savedTopAlloca, savedTopNoFrame, rw.curMem)
		}
		if lastPrologMemOrig != mir.NoValue {
			rw.memMap[lastPrologMemOrig] = rw.curMem
		}
	}

	copyOpWithCurMem := func(oldVid mir.ValueID, v *mir.Value, origArgs []mir.ValueID) {
		newArgs := make([]mir.ValueID, len(origArgs))
		reqMem := v.Op.RequiresMem()
		for i, a := range origArgs {
			if reqMem && i == len(origArgs)-1 {
				newArgs[i] = rw.curMem
			} else {
				newArgs[i] = rw.dataArg(a)
			}
		}
		id := rw.emit(v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, newArgs...)
		rw.valMap[oldVid] = id
		if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
			rw.memMap[oldVid] = id
		}
	}

	order := rw.rpoOrder()
	for _, bi := range order {
		ob := &orig.Blocks[bi]
		rw.origBlk = bi
		rw.curBlk = rw.blockEntry[bi]
		rw.curMem = rw.newV0

		var phiSpills []mir.ValueID
		didNonPhi := false

		flushPhiSpills := func() {
			if didNonPhi {
				return
			}
			didNonPhi = true
			if hasEH && uint32(bi) == ehUnwindBlk {
				if needFrame && frameAlloca != mir.NoValue {
					tlsP := emitLoadTlsForPop()
					rw.emitStore(tlsP, frameAlloca)
				} else if savedTopAlloca != mir.NoValue {
					tlsP := emitAcquireTls()
					topV := rw.emit(mir.OpLoad, l.tidUnsafePtr, 0, "", mir.FlagVolatile, savedTopAlloca, rw.curMem)
					rw.emitStore(tlsP, topV)
				}
			}
			if !sinkLazyStores {
				for _, origVid := range phiSpills {
					for _, ex := range slotsByOrig[origVid] {
						emitStoreExtract(ex, rw.valMap[origVid])
					}
				}
			}
		}

		for idx, vid := range ob.Values {
			if bi == 0 && idx == pushAfterIdx {
				emitEntrySetup()
			}
			v := &orig.Values[vid]
			rw.curLine = v.Line
			origArgs := orig.ValueArgs(vid)
			if v.Op.RequiresMem() && len(origArgs) > 0 {
				rw.curMem = rw.memArg(origArgs[len(origArgs)-1])
			}
			if bi == 0 && hoistedB0RangeSet[vid] {
				rw.memMap[vid] = rw.curMem
				continue
			}

			switch v.Op {
			case mir.OpInitMem:
				id := rw.emit(mir.OpInitMem, v.Type, 0, "", mir.FlagIsMem)
				rw.newV0 = id
				rw.valMap[vid] = id
				rw.memMap[vid] = id

			case mir.OpPhi:
				isMem := (v.Flags & mir.FlagIsMem) != 0
				var flags mir.ValueFlags
				if isMem {
					flags = mir.FlagIsMem
				}
				id := rw.emit(mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, flags)
				rw.valMap[vid] = id
				if isMem {
					rw.memMap[vid] = id
				}
				rw.pendingPhis = append(rw.pendingPhis, pendingPhi{
					oldVid: vid,
					newVid: id,
					oldBlk: bi,
					isMem:  isMem,
				})
				if !isMem && !sinkLazyStores && len(slotsByOrig[vid]) > 0 {
					phiSpills = append(phiSpills, vid)
				}

			default:
				if bi != 0 {
					flushPhiSpills()
				}

				// Emit pre-safepoint lazy push / sunk root stores / dead-slot nulling.
				didPreMem := false
				var scopedTls mir.ValueID = mir.NoValue
				if needFrame && pushedEntry && activeSPSet[vid] {
					if useLazyPush && scopedPushPop[vid] {
						didPreMem = true
						if sinkLazyStores {
							// Store live roots and zero only non-live slots BEFORE linking frame.
							emitZeroSlots(liveColorsBySP[vid])
							for _, ex := range liveExtsBySP[vid] {
								emitStoreExtract(ex, rw.dataArg(ex.origVid))
							}
							scopedTls = emitPushFrame(false, nil)
						} else {
							// Slots are already maintained at def sites; zero dead slots & link frame.
							if toNull := nullSlotsBefore[vid]; len(toNull) > 0 {
								nilP := rw.emitConstNil(l.tidUnsafePtr)
								for w := 0; w < len(toNull); w++ {
									bw := toNull[w]
									for bw != 0 {
										tz := bits.TrailingZeros64(bw)
										bw &= bw - 1
										emitStoreSlotVal(w*64+tz, nilP)
									}
								}
							}
							scopedTls = emitPushFrame(false, nil)
						}
					} else {
						if useLazyPush {
							if lp, isLazy := lazyPushAt[vid]; isLazy {
								didPreMem = true
								zeroOnPush := sinkLazyStores
								if !lp.mayPushed {
									tlsP := emitPushFrame(zeroOnPush, nil)
									if lazyTlsAlloca != mir.NoValue {
										rw.emitStore(lazyTlsAlloca, tlsP)
									}
								} else {
									// Conditional lazy push: if frame.prev == 1 { push }
									fromBB := rw.curBlk
									prevP := rw.emitLoad(frameAlloca, l.tidUnsafePtr)
									prevU := rw.emit(mir.OpConvert, l.tidUintptr, 0, "", 0, prevP)
									isUnpushed := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, prevU, rw.emitConstInt(l.tidUintptr, 1))
									preMem := rw.curMem
									pushBB := rw.newSubBlock("gc.lpush.do")
									contBB := rw.newSubBlock("gc.lpush.cont")
									rw.setBranch(fromBB, isUnpushed, pushBB, contBB)

									rw.curBlk = pushBB
									rw.curMem = preMem
									tlsP := emitPushFrame(zeroOnPush, nil)
									if lazyTlsAlloca != mir.NoValue {
										rw.emitStore(lazyTlsAlloca, tlsP)
									}
									pushMem := rw.curMem
									rw.setJump(pushBB, contBB)

									rw.setCurBlock(contBB)
									rw.emitPhiAt(contBB, l.tidVoid, true,
										phiIncoming{val: preMem, blk: fromBB},
										phiIncoming{val: pushMem, blk: pushBB},
									)
								}
							}
						}
						if useLazyPush && sinkLazyStores {
							if exts := liveExtsBySP[vid]; len(exts) > 0 {
								didPreMem = true
								for _, ex := range exts {
									emitStoreExtract(ex, rw.dataArg(ex.origVid))
								}
							}
						}
						if toNull := nullSlotsBefore[vid]; len(toNull) > 0 {
							didPreMem = true
							nilP := rw.emitConstNil(l.tidUnsafePtr)
							for w := 0; w < len(toNull); w++ {
								bw := toNull[w]
								for bw != 0 {
									tz := bits.TrailingZeros64(bw)
									bw &= bw - 1
									emitStoreSlotVal(w*64+tz, nilP)
								}
							}
						}
					}
				}

				if didPreMem {
					copyOpWithCurMem(vid, v, origArgs)
				} else {
					rw.copyOp(vid, v, origArgs)
				}

				if needFrame && rangeAllocSet[vid] {
					if newID := rw.valMap[vid]; newID != mir.NoValue && int(newID) < len(rw.fn.Values) {
						rw.fn.Values[newID].Flags &^= mir.FlagNoZeroInit
					}
				}
				if needFrame && pushedEntry {
					if scopedTls != mir.NoValue {
						// Immediately pop one-shot scoped push after safepoint returns.
						emitInlinePop(scopedTls)
						if lazyNeedsSentinel {
							rw.emitStore(frameAlloca, emitSentinelPtr())
						}
						if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
							rw.memMap[vid] = rw.curMem
						}
					}
					if ri, isLateRange := lateRangeIdx[vid]; isLateRange {
						rr := ranges[ri]
						emitStoreRange(ri, rw.valMap[vid], rr.ptrData, rr.bitmap)
						if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
							rw.memMap[vid] = rw.curMem
						}
					}
					if !sinkLazyStores {
						if exs := slotsByOrig[vid]; len(exs) > 0 {
							for _, ex := range exs {
								emitStoreExtract(ex, rw.valMap[vid])
							}
							if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
								rw.memMap[vid] = rw.curMem
							}
						}
					}
				}
			}
		}

		if bi == 0 {
			emitEntrySetup()
		} else {
			flushPhiSpills()
		}

		// Pop shadow frame before TermReturn (conditional/skipped under lazyPush).
		if ob.Term == mir.TermReturn && needFrame && frameAlloca != mir.NoValue {
			if useLazyPush {
				ri := retLazyInfo[bi]
				if ri.mayPushed {
					if ob.TermMem != mir.NoValue {
						rw.curMem = rw.memArg(ob.TermMem)
					}
					if ri.mustPushed {
						emitInlinePop(emitLoadTlsForPop())
					} else {
						fromBB := rw.curBlk
						prevP := rw.emitLoad(frameAlloca, l.tidUnsafePtr)
						prevU := rw.emit(mir.OpConvert, l.tidUintptr, 0, "", 0, prevP)
						isPushed := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, prevU, rw.emitConstInt(l.tidUintptr, 1))
						preMem := rw.curMem
						popBB := rw.newSubBlock("gc.lpop.do")
						retBB := rw.newSubBlock("gc.lpop.ret")
						rw.setBranch(fromBB, isPushed, popBB, retBB)

						rw.curBlk = popBB
						rw.curMem = preMem
						rw.emitStore(emitLoadTlsForPop(), prevP)
						popMem := rw.curMem
						rw.setJump(popBB, retBB)

						rw.setCurBlock(retBB)
						rw.emitPhiAt(retBB, l.tidVoid, true,
							phiIncoming{val: preMem, blk: fromBB},
							phiIncoming{val: popMem, blk: popBB},
						)
					}
					if rw.termMemOverride == nil {
						rw.termMemOverride = make(map[int]mir.ValueID)
					}
					rw.termMemOverride[bi] = rw.curMem
				}
			} else {
				if ob.TermMem != mir.NoValue {
					rw.curMem = rw.memArg(ob.TermMem)
				}
				emitInlinePop(emitLoadTlsForPop())
				if rw.termMemOverride == nil {
					rw.termMemOverride = make(map[int]mir.ValueID)
				}
				rw.termMemOverride[bi] = rw.curMem
			}
		}
	}

	return rw.finalize()
}
