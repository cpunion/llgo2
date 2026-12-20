package lower

import (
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
// Per-function GC shadow-stack plan & orchestrator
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

type coloredExtract struct {
	rootID  int
	origVid mir.ValueID
	path    []int64
	slotIdx int
}

type lazySiteInfo struct {
	mayPushed  bool
	mustPushed bool
}

type hoistPushEdge struct {
	from int
	to   int
}

type fieldStoreKey struct {
	alloc mir.ValueID
	field int64
}

type rootUnwrapCtx struct {
	nonGCAlloc          map[mir.ValueID]bool
	singleStoreSrc      map[mir.ValueID]mir.ValueID
	singleFieldStoreSrc map[fieldStoreKey]mir.ValueID
	fieldInitZeroAllocs map[mir.ValueID]bool
	immArgs             map[mir.ValueID]bool
}

// gcShadowPlan holds all per-function analysis results shared across the
// liveness, coloring, shrink-wrapping, dirty-slot, and IR-rewriting stages.
type gcShadowPlan struct {
	l             *opsLowerer
	orig          *mir.Func
	decl          *backend.FuncDecl
	rangeRootTid  hir.TypeID
	ptrPathsCache map[hir.TypeID][][]int64
	spSum         *unitSafepointSummary

	ehUnwindBlk    uint32
	hasEH          bool
	nVals          int
	nBlks          int
	blkOf          []int
	posOf          []int
	pushAfterIdx   int
	inProlog       map[mir.ValueID]bool
	coroTlsOrigVid mir.ValueID
	b0HasPred      bool

	// Stage 1: safepoints & unescaped allocas.
	hasSafepoint        bool
	callsSetjmp         bool
	isSafepoint         []bool
	safepoints          []mir.ValueID
	nonGCAlloc          map[mir.ValueID]bool
	singleStoreSrc      map[mir.ValueID]mir.ValueID
	singleFieldStoreSrc map[fieldStoreKey]mir.ValueID
	fieldInitZeroAllocs map[mir.ValueID]bool

	// Stage 2: ranged alloca roots.
	ranges            []shadowRangeRoot
	lateRangeIdx      map[mir.ValueID]int
	hoistedB0Ranges   []mir.ValueID
	hoistedB0RangeSet map[mir.ValueID]bool
	rangeAllocSet     map[mir.ValueID]bool

	// Stage 3-4: canonical SSA roots & backward liveness.
	roots          []rootInfo
	defRoots       [][]int
	useRoots       [][]int
	phiPredUses    [][]int
	termUses       [][]int
	activeRootMask []uint64
	liveAtSP       map[mir.ValueID][]uint64
	liveAfterDef   map[mir.ValueID][]uint64
	liveAfterPhis  [][]uint64

	// Stage 5: active root coloring & active safepoints.
	needFrame      bool
	K              int
	cWords         int
	slotsByOrig    map[mir.ValueID][]coloredExtract
	activeSPSet    map[mir.ValueID]bool
	liveColorsBySP map[mir.ValueID][]uint64
	liveExtsBySP   map[mir.ValueID][]coloredExtract

	// Stage 6-7: shrink-wrapping & dirty-slot dead-root nulling.
	useLazyPush       bool
	sinkLazyStores    bool
	lazyNeedsSentinel bool
	scopedPushPop     map[mir.ValueID]bool
	lazyPushAt        map[mir.ValueID]lazySiteInfo
	hoistPushAtEnd    map[int]lazySiteInfo
	hoistPushOnEdge   map[hoistPushEdge]lazySiteInfo
	hoistStoresAtEnd  map[int][]coloredExtract
	hoistStoresOnEdge map[hoistPushEdge][]coloredExtract
	skipLazyStoreAtSP map[mir.ValueID]map[int]bool // sp -> set of hoisted slotIdx to skip
	retLazyInfo       map[int]lazySiteInfo
	nullSlotsBefore   map[mir.ValueID][]uint64
}

func rewriteFuncGCShadow(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, rangeRootTid hir.TypeID, ptrPathsCache map[hir.TypeID][][]int64, spSum *unitSafepointSummary) *mir.Func {
	p := newGCShadowPlan(l, orig, decl, rangeRootTid, ptrPathsCache, spSum)
	if !p.analyzeSafepoints() {
		return orig
	}
	p.analyzeNonGCAllocs()
	p.collectShadowRanges()
	p.collectCanonicalRoots()
	p.computeRootLiveness()
	if !p.colorActiveRoots() {
		return orig
	}
	p.analyzeLazyShrinkWrap()
	p.analyzeDirtySlots()
	return p.rewriteFunction()
}
