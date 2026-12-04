// Package coro implements llgo2's pure-Go 4-stage stackless coroutine lowering
// over Flat Arena Go-MIR (replacing LLVM coro-split and Wasm Binaryen Asyncify).
//
// Pipeline:
//
//	Stage 1 (analyze.go): Bottom-up MaySuspend + Spawned + TrySyncEligible classification
//	Stage 2/3 (frame.go): Exact SSA liveness across suspend points + ptrdata-prefix Frame layout
//	Stage 4 (lower.go):   Lowering to standard MIR functions (F$alloc, F$resume, F$spawn)
//	                      that pass mir.Verify and compile on LLVM 22, Wasm, Embedded, and Tier-0.
package coro

import (
	"github.com/xgo-dev/llgo2/mir"
)

// CoroStatus return codes for F$resume(frame) -> int32.
const (
	StatusDone      int64 = 0 // Coroutine finished execution
	StatusSuspended int64 = 1 // Coroutine yielded/parked and will be resumed later
)

// FuncClass records Stage 1 interprocedural coroutine classification for one function.
type FuncClass struct {
	Name            string
	DirectSuspend   bool // Contains OpCoroSuspend, OpChanSend, or OpChanRecv
	MaySuspend      bool // DirectSuspend OR calls a MaySuspend function
	Spawned         bool // Target of a `go f(...)` statement (OpGoSpawn)
	HasPreemptLoop  bool // Contains OpPreemptCheck inside a loop
	TrySyncEligible bool // May suspend only via preemption or non-blocking fast path
}

// NeedsLowering reports whether this function requires stackless coroutine
// state-machine lowering (F$alloc / F$resume / F$spawn).
func (fc *FuncClass) NeedsLowering() bool {
	return fc != nil && (fc.MaySuspend || fc.Spawned)
}

// Analysis holds Stage 1 classification results for a compilation unit.
type Analysis struct {
	Classes map[string]*FuncClass
}

// AnalyzeUnit runs Stage 1 bottom-up MaySuspend, Spawned, and TrySyncEligible
// analysis across all MIR functions in a compilation unit.
//
// Plain functions (neither MaySuspend nor Spawned) are never transformed,
// preserving zero coroutine overhead and zero code-size bloat.
func AnalyzeUnit(funcs []*mir.Func) *Analysis {
	a := &Analysis{
		Classes: make(map[string]*FuncClass, len(funcs)),
	}
	callees := make(map[string][]string, len(funcs))

	for _, fn := range funcs {
		fc := &FuncClass{Name: fn.Name}
		a.Classes[fn.Name] = fc
		for i := range fn.Values {
			v := &fn.Values[i]
			switch v.Op {
			case mir.OpCoroSuspend, mir.OpChanSend, mir.OpChanRecv:
				fc.DirectSuspend = true
				fc.MaySuspend = true
			case mir.OpPreemptCheck:
				fc.HasPreemptLoop = true
			case mir.OpCall:
				if v.AuxSym != "" {
					callees[fn.Name] = append(callees[fn.Name], v.AuxSym)
				}
			}
		}
	}

	// Mark targets of OpGoSpawn (`go f(...)`).
	for _, fn := range funcs {
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpGoSpawn && v.AuxSym != "" {
				if fc, ok := a.Classes[v.AuxSym]; ok {
					fc.Spawned = true
				}
			}
		}
	}

	// Bottom-up fixpoint propagation of MaySuspend across call graph.
	changed := true
	for changed {
		changed = false
		for _, fn := range funcs {
			fc := a.Classes[fn.Name]
			if fc.MaySuspend {
				continue
			}
			for _, callee := range callees[fn.Name] {
				if cfc, ok := a.Classes[callee]; ok && cfc.MaySuspend {
					fc.MaySuspend = true
					changed = true
					break
				}
			}
		}
	}

	// Classify TrySyncEligible: functions that only suspend on contention/preemption.
	for _, fc := range a.Classes {
		if fc.MaySuspend && !fc.DirectSuspend && fc.HasPreemptLoop {
			fc.TrySyncEligible = true
		}
	}

	return a
}

// IsAsync reports whether sym may suspend and therefore uses $alloc/$resume ABI.
func (a *Analysis) IsAsync(sym string) bool {
	if a == nil {
		return false
	}
	fc := a.Classes[sym]
	return fc != nil && fc.MaySuspend
}

// NeedsLowering reports whether sym must be lowered to stackless state-machine form.
func (a *Analysis) NeedsLowering(sym string) bool {
	if a == nil {
		return false
	}
	return a.Classes[sym].NeedsLowering()
}
