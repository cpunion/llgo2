package pass

import "github.com/xgo-dev/llgo2/mir"

// runCWrapCoalesce (ADR-09) merges consecutive Tier-1 OpForeignCall nodes in the
// same basic block into a single outer Per-M TLS enter/exit region when every
// intervening instruction is pure, non-allocating, non-suspending, and
// non-panicking. The earlier call is tagged FlagNoExitC and the later call is
// tagged FlagNoEnterC so the backend emits only ONE TLS enter before the first
// call and ONE TLS exit after the last call.
func runCWrapCoalesce(fn *mir.Func, stats *Stats) {
	if fn == nil {
		return
	}
	for bi := range fn.Blocks {
		vals := fn.Blocks[bi].Values
		lastWrapVID := mir.NoValue
		for _, vid := range vals {
			v := &fn.Values[vid]
			if v.Op == mir.OpForeignCall &&
				(v.Flags&mir.FlagCWrapSafe) != 0 &&
				(v.Flags&mir.FlagNonBlocking) == 0 {
				if lastWrapVID != mir.NoValue {
					fn.Values[lastWrapVID].Flags |= mir.FlagNoExitC
					v.Flags |= mir.FlagNoEnterC
					stats.CWrapsCoalesced++
				}
				lastWrapVID = vid
				continue
			}
			if lastWrapVID != mir.NoValue && !isCWrapCoalesceSafeOp(v) {
				lastWrapVID = mir.NoValue
			}
		}
	}
}

// isCWrapCoalesceSafeOp reports whether v can safely execute inside a coalesced
// Per-M in-C region without invoking the Go runtime, allocating, suspending,
// or panicking.
func isCWrapCoalesceSafeOp(v *mir.Value) bool {
	switch v.Op {
	case mir.OpInitMem, mir.OpParam, mir.OpPhi,
		mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstString, mir.OpConstNil, mir.OpConstComplex,
		mir.OpAdd, mir.OpSub, mir.OpMul,
		mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq,
		mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor, mir.OpShl, mir.OpShr, mir.OpNeg, mir.OpNot, mir.OpConvert,
		mir.OpAlloc, mir.OpGlobalAddr, mir.OpFieldAddr, mir.OpFieldExtract, mir.OpLoad, mir.OpStore,
		mir.OpStringLen, mir.OpSliceCap,
		mir.OpPackTuple, mir.OpExtractTuple,
		mir.OpUnsafeAdd, mir.OpUnsafeData, mir.OpUnsafeSlice, mir.OpUnsafeString,
		mir.OpComplexMake, mir.OpComplexReal, mir.OpComplexImag:
		return true
	case mir.OpSliceIndex, mir.OpSliceElemAddr:
		return (v.Flags & mir.FlagInBounds) != 0
	case mir.OpForeignCall:
		// Tier-0 leaf C calls (//llgo:nonblocking or pure libc allowlist) can run
		// inside an active in-C region without touching scheduler state.
		return (v.Flags & mir.FlagNonBlocking) != 0
	default:
		return false
	}
}
