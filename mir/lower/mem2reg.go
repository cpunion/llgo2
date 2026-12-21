package lower

import (
	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// promoteAllocasToSSAInPlace runs llgo2's canonical pure-Go MIR Mem2Reg +
// small-struct field SROA pass (mir.PromoteAllocasToSSA) over all non-synthetic
// functions in l.unit.
//
// Why this matters for non-LLVM backends (Kova / Pure-Go Tier-0):
//  1. Before small-function inlining: eliminates parameter-copy and local
//     OpAllocs so small helpers shrink ~35-45% and drop entryAllocs to 0.
//  2. Before LowerOps: exposes pure SSA pointers to nilcheck_elim.go, removing
//     redundant nil checks inside hot loops.
//  3. Before LowerGCShadow: eliminates non-escaping scalar, pointer, slice,
//     string, interface, and small-struct OpAllocs BEFORE LowerGCShadow would
//     otherwise register them into gc_frame.ranges[] (escaping their addresses
//     into memory and permanently blocking backend mem2reg). Live promoted
//     pointers remain precisely rooted via gc_frame.slots[] across safepoints.
func promoteAllocasToSSAInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil {
		return
	}
	for i, fn := range l.unit.Funcs {
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		decl := l.findDecl(fn.Name)
		if decl != nil && decl.Synthetic {
			continue
		}
		if nf := promoteFuncAllocasToSSA(l, fn, decl); nf != fn {
			l.unit.Funcs[i] = nf
		}
	}
}

func promoteFuncAllocasToSSA(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl) *mir.Func {
	if orig == nil || len(orig.Blocks) == 0 || len(orig.Values) == 0 {
		return orig
	}
	if decl != nil && (decl.Synthetic || decl.EHUnwindBlock != 0) {
		return orig
	}
	// Guard TypeTuple promotion to non-coro, bounded-CFG functions: in tiny/medium
	// helpers (e.g. Memory.load/store) promoting (T, bool) multi-return tuple
	// allocas eliminates all stack writes, whereas in giant coroutine dispatch
	// loops promoting dozens of cold error-path tuple allocas inflates SSA live
	// ranges and perturbs backend linear-scan register allocation.
	isCoroFn := orig.IsCoro || orig.IsCoroResume ||
		(decl != nil && (decl.IsCoro || decl.IsCoroResume || decl.IsCoroCold))
	allowTupleMax := 0
	if !isCoroFn {
		allowTupleMax = 128
	}
	nf, _, _ := mir.PromoteAllocasToSSA(orig, l.unit.Types, mir.Mem2RegOptions{
		SkipDeferFuncs:             true,
		EnableFieldSROA:            true,
		AllowStructWhole:           true,
		AllowTupleMaxBlocks:        allowTupleMax,
		DeferExitOnlyNonGCLoopPhis: true,
		OpsLowered:                 l.unit.OpsLowered,
		BoolTypeID:                 l.tidBool,
		TypeSize: func(tid hir.TypeID) int64 {
			return l.physOf(tid).size
		},
		TypeHasPtr: func(tid hir.TypeID) bool {
			pd, _ := l.typeGC(tid)
			return pd > 0
		},
	})
	return nf
}
