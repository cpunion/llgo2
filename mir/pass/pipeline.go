// Package pass implements pure-Go, zero-LLVM high-level Go-MIR analysis and
// optimization passes run ONCE per package in driver/unit_build.go BEFORE
// coroutine lowering (mir/coro) and BEFORE Core-IR lowering (mir/lower).
//
// Layering boundary (one-way: mir/lower -> mir/pass, never reverse):
//   - mir/pass operates on high-level Go-MIR (preserving OpSlice*, OpMap*,
//     OpIfaceInvoke, OpDefer*, etc.): Intrinsics, Devirt, Escape, Prove (BCE /
//     nil-check), StripMining, CWrapCoalesce, ClosureOpt, FMV, PruneDeadFuncs.
//   - mir/pass also exposes targeted post-inline entry points (ProveFuncs,
//     StripMineAffectedFuncs) invoked by mir/lower after mem2reg + inline_small.
//   - Every pass preserves all mir.Verify invariants (SSA dominance, CFG, Phi
//     arity, and explicit Mem tokens).
package pass

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// FuncEscapeSummary encodes Go/LLGo-style interprocedural per-parameter escape
// and read-only facts computed by monotonic fixed-point analysis over HIR.
type FuncEscapeSummary struct {
	NoEscapeMask    uint64    // Bit k: param k escapes to neither heap nor return (bit 63: .env self)
	RetAliasMask    uint64    // Bit k: param k may flow to one or more return slots (never heap)
	RetSlotMask     [4]uint64 // RetSlotMask[r] bit k: param k may flow to return tuple slot r (0..3)
	PtrNoEscapeMask uint64    // Bit k: pointer param k itself never escapes (only *param content may; derefs >= 1)
	NoSelfPtrMask   uint64    // Bit k: pointer/slice param k never escapes, never returns, and never installs self-pointers (even via abi.NoEscape)
	CalleeOnlyMask  uint64    // Bit k: func-valued param k is only invoked (never stored to heap/return)
	ReadOnlyMask    uint64    // Bit k: []byte/ptr param k is never mutated and never escapes (zero-copy []byte(s))
	EnvFieldMask    uint64    // For .env closures: bit f (1..63): env field f address never escapes
}

// Options controls which Go-MIR optimization passes run.
type Options struct {
	OptLevel       int // 0 = O0 (semantic-preserving only), >=1 = optimize
	EnableEscape   bool
	EnableProveBCE bool
	EnableDevirt   bool
	EnableStripMin    bool
	EnableIntrins     bool
	EnableCWrapCoal   bool
	VerifyAfter       bool
	Pkg                  *hir.Package                    // Optional HIR package context (for exact vtable devirt)
	NoEscapeParamMask    func(sym string) uint64         // Optional cross-pkg param no-escape bitmask (bit k = param k does not escape)
	RetAliasParamMask    func(sym string) uint64         // Optional cross-pkg param->return-only bitmask (bit k = param k only aliases into return value)
	EnvFieldNoEscapeMask func(sym string) uint64         // Optional closure .env per-field no-escape bitmask (bit f = env field f does not escape)
	EscapeSummary        func(sym string) FuncEscapeSummary                // Optional rich Go/LLGo-style interprocedural summary
	IfaceEscapeSummary   func(methodName string, numParams int) FuncEscapeSummary // Optional closed-world interface method escape summary
	UniqueIfaceImpl      func(ifaceSlotKey string) string                  // Optional closed-world RTA unique concrete method symbol for CanonicalIfaceSlotKey
	FactoryIfaceMethod   func(callSym, ifaceSlotKey string) string         // Optional modular factory-return concrete method symbol (e.g. crypto/sha256.New -> *Digest)
	NoNormalSafepoint    func(sym string) bool                             // Optional whole-program acyclic pure leaf predicate (no loops, allocs, blocking, or recursion)
}

// DefaultOptions returns the standard pass configuration for optLevel.
func DefaultOptions(optLevel int) Options {
	verify := mir.VerifyEnabled()
	if optLevel <= 0 {
		return Options{OptLevel: 0, EnableEscape: true, VerifyAfter: verify}
	}
	return Options{
		OptLevel:       optLevel,
		EnableEscape:   true,
		EnableProveBCE: true,
		EnableDevirt:   true,
		EnableStripMin:  true,
		EnableIntrins:   true,
		EnableCWrapCoal: true,
		VerifyAfter:     verify,
	}
}

// Stats records optimization counts for diagnostics, benchmarking, and tests.
type Stats struct {
	StackPromoted   int // OpHeapAlloc promoted to stack OpAlloc
	NoScanTagged    int // Allocations tagged FlagNoScan
	BoundsElided    int // OpSliceIndex tagged FlagInBounds
	NilChecksElided int // OpNilCheck tagged FlagNonNil
	Devirtualized   int // OpIfaceInvoke rewritten to direct OpCall
	LoopsStripped   int // Countable loops strip-mined for SIMD + preemption
	IntrinsicsFound int // Calls rewritten to hardware OpIntrinsic
	DeadFuncsPruned int // Unreachable functions pruned by DeadMethod
	CWrapsCoalesced int // Consecutive Tier-1 C calls coalesced into one TLS region
}

// RunFunc executes the enabled per-function Go-MIR optimization passes in order.
func RunFunc(fn *mir.Func, types []hir.TypeDesc, opts Options, stats *Stats) error {
	if fn == nil {
		return nil
	}
	if stats == nil {
		stats = &Stats{}
	}
	if opts.EnableIntrins {
		runIntrinsics(fn, stats)
		if opts.VerifyAfter {
			if err := mir.Verify(fn); err != nil {
				return err
			}
		}
	}
	if opts.EnableDevirt {
		runDevirt(fn, opts.Pkg, opts.UniqueIfaceImpl, opts.FactoryIfaceMethod, stats)
		if opts.VerifyAfter {
			if err := mir.Verify(fn); err != nil {
				return err
			}
		}
	}
	if opts.EnableEscape {
		runEscape(fn, types, opts.NoEscapeParamMask, opts.RetAliasParamMask, opts.EnvFieldNoEscapeMask, opts.EscapeSummary, opts.IfaceEscapeSummary, stats)
		if opts.VerifyAfter {
			if err := mir.Verify(fn); err != nil {
				return err
			}
		}
	}
	if opts.EnableProveBCE {
		runProve(fn, types, stats)
		if opts.VerifyAfter {
			if err := mir.Verify(fn); err != nil {
				return err
			}
		}
	}
	if opts.EnableStripMin {
		runStripMining(fn, types, opts.NoNormalSafepoint, stats)
		if opts.VerifyAfter {
			if err := mir.Verify(fn); err != nil {
				return err
			}
		}
	}
	if opts.EnableCWrapCoal {
		runCWrapCoalesce(fn, stats)
		if opts.VerifyAfter {
			if err := mir.Verify(fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// ProveFuncs runs bounds-check and nil-check elimination across a slice of
// functions (e.g. after mem2reg and MIR small-function inlining expose new
// SSA OpSliceSub lengths and inlined slice accesses).
func ProveFuncs(funcs []*mir.Func, types []hir.TypeDesc) {
	var stats Stats
	for _, fn := range funcs {
		if fn != nil {
			runProve(fn, types, &stats)
		}
	}
}

// StripMineAffectedFuncs incrementally re-runs StripMining only on loops
// overlapping affectedBlocks for each modified function.
func StripMineAffectedFuncs(
	funcs []*mir.Func,
	types []hir.TypeDesc,
	isPureLeaf func(string) bool,
	affected map[int]map[mir.BlockID]bool,
) int {
	if len(affected) == 0 {
		return 0
	}
	var stats Stats
	total := 0
	for idx, blks := range affected {
		if idx < 0 || idx >= len(funcs) || funcs[idx] == nil || len(blks) == 0 {
			continue
		}
		total += StripMineIncremental(funcs[idx], types, isPureLeaf, blks, &stats)
	}
	return total
}
