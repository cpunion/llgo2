// Package lower implements the unified pure-Go Core-IR lowering and
// backend-shared post-coro optimization pipeline invoked by backends (LLVM,
// Kova, Tier-0) via LowerUnit.
//
// Layering boundary (one-way: mir/lower -> mir/pass, never reverse):
//   - High-level pre-coro Go-MIR optimizations live in mir/pass (run once in
//     driver/unit_build.go before mir/coro).
//   - Core-IR lowering + post-coro passes live here in mir/lower: RTTI/vtable/GC
//     descriptors, opt-in mem2reg + small-function MIR inlining (plus targeted
//     pass.ProveFuncs / pass.StripMineAffectedFuncs + byte combining), high-level
//     op lowering (container/map/iface/cmp/arith/atomic), C-fence & C-ABI,
//     Defer/EH, and optional 2B GC shadow stack.
package lower

import (
	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/pass"
)

// UnitOptions configures the unified pure-Go Core-IR lowering pipeline.
type UnitOptions struct {
	RTTI              Options
	Ops               OpsOptions
	EnableSmallInline bool
	EnableGCShadow    bool
}

// LowerUnit runs the complete pure-Go Core-IR lowering pipeline (RTTI, Ops,
// C-ABI, Defer/EH, and optional 2B GC shadow stack) in a single shallow Unit
// clone, sharing one targetInfo, one incrementally updated physical layout
// table, one symbol index, and one primitive TypeID scan across all passes.
//
// LowerUnit is pure (does not mutate input unit) and idempotent.
func LowerUnit(unit *backend.Unit, opts UnitOptions) *backend.Unit {
	if unit == nil {
		return nil
	}
	if unit.RTTILowered && unit.OpsLowered && unit.CABILowered && unit.DeferLowered &&
		(!opts.EnableGCShadow || unit.GCShadowLowered) {
		return unit
	}

	out := *unit
	out.Types = append([]hir.TypeDesc(nil), unit.Types...)
	out.TypeGC = append([]backend.TypeGCInfo(nil), unit.TypeGC...)
	out.Strings = append([]string(nil), unit.Strings...)
	out.Globals = append([]backend.GlobalDecl(nil), unit.Globals...)
	out.Decls = append([]backend.FuncDecl(nil), unit.Decls...)
	out.Funcs = append([]*mir.Func(nil), unit.Funcs...)
	out.VTables = append([]backend.VTableDecl(nil), unit.VTables...)

	ti := computeTargetInfo(out.Target)
	phys := computePhysTypeLayouts(out.Types, out.TypeGC, ti)

	if !out.RTTILowered {
		lowerRTTIInPlace(&out, ti, &phys, opts.RTTI)
	}

	opsOpts := opts.Ops
	if opsOpts.GOROOTMinor == 0 {
		opsOpts.GOROOTMinor = opts.RTTI.GOROOTMinor
	}
	if opts.EnableGCShadow && ti.isNativeGoGC {
		opsOpts.LowerPreemptCheck = true
	}
	l := newOpsLowererWithPhys(&out, opsOpts, ti, phys)
	var preOptFuncs []*mir.Func
	var inlinedAffected map[int]map[mir.BlockID]bool
	if opts.Ops.OptLevel >= backend.OptO2 && !out.OpsLowered {
		preOptFuncs = append([]*mir.Func(nil), out.Funcs...)
	}
	if opts.EnableSmallInline && !out.OpsLowered {
		promoteAllocasToSSAInPlace(l)
		inlinedAffected = inlineSmallFuncsInPlace(l, opts.Ops.OptLevel)
	}
	if !out.OpsLowered {
		if opts.EnableGCShadow || opts.EnableSmallInline {
			promoteAllocasToSSAInPlace(l)
		}
		if opts.Ops.OptLevel >= backend.OptO2 {
			// Re-run Prove (BCE + nil-check elimination) ONLY on emitted functions
			// modified by mem2reg or small inlining so newly promoted slice
			// reassignments (`b = b[i:i+8]`) and inlined helpers get full BCE with
			// minimal compile-time overhead, then incrementally re-run StripMining
			// ONLY on loops overlapping inlined call sites before combining byte ops.
			var toProve []*mir.Func
			var stripAffected map[int]map[mir.BlockID]bool
			for i, fn := range out.Funcs {
				if fn == nil || (i < len(preOptFuncs) && fn == preOptFuncs[i]) {
					continue
				}
				if d := l.findDecl(fn.Name); d != nil && (d.AvailableExternally || d.IsCoroResume) {
					continue
				}
				toProve = append(toProve, fn)
				if blks := inlinedAffected[i]; len(blks) > 0 {
					if stripAffected == nil {
						stripAffected = make(map[int]map[mir.BlockID]bool, len(inlinedAffected))
					}
					stripAffected[i] = blks
				}
			}
			if len(toProve) > 0 {
				pass.ProveFuncs(toProve, out.Types)
			}
			if len(stripAffected) > 0 {
				isPureLeaf := func(sym string) bool {
					d := l.findDecl(sym)
					return d != nil && d.NoNormalSafepoint
				}
				pass.StripMineAffectedFuncs(out.Funcs, out.Types, isPureLeaf, stripAffected)
			}
			combineByteLoadsStoresInPlace(l, opts.Ops.OptLevel)
		}
		lowerOpsInPlace(l)
		if opts.Ops.OptLevel >= backend.OptO2 && ti.isNativeGoGC {
			sinkNoSuspendGuardsInPlace(l)
		}
	}
	if !out.CABILowered {
		lowerCFenceInPlace(l)
		lowerCABIInPlace(l)
	}
	if !out.DeferLowered {
		lowerDeferInPlace(l)
	}
	if opts.EnableGCShadow && !out.GCShadowLowered {
		promoteAllocasToSSAInPlace(l)
		lowerGCShadowInPlace(l)
	}
	return &out
}
