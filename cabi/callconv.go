// Package cabi implements pure-Go 1.20 multi-architecture C ABI classification
// and calling-convention lowering policies (AAPCS64, System V AMD64, Win64,
// Wasm32, and 32-bit embedded targets).
//
// Like llgo, llgo2 builds its default calling convention on top of cabi while
// explicitly distinguishing CallConvGo from CallConvC across HIR, MIR, and
// backend boundaries so Go-internal calls can evolve independently in the
// future (e.g., to fastcc or a custom register ABI) without breaking C interop.
package cabi

// CallConv explicitly distinguishes the semantic calling convention of a
// function declaration or call site across HIR, MIR, and Backend.
type CallConv uint8

const (
	// CallConvGo is a standard Go function or method. Under PolicyUnifiedCABI
	// (default) backends lower it via cabi; future policies may optimize it
	// independently (e.g., fastcc / register ABI) without changing IR semantics.
	CallConvGo CallConv = 0
	// CallConvC is an external C / cgo / //go:linkname C.* / //llgo:cdecl symbol.
	// It ALWAYS lowers strictly via the target's native C ABI.
	CallConvC CallConv = 1
	// CallConvAsync is a stackless coroutine poll/resume entry point.
	CallConvAsync CallConv = 2
	// CallConvInternal is a compiler-synthesized helper (init, thunk, RTTI).
	CallConvInternal CallConv = 3
	// CallConvIntrinsic is an LLVM intrinsic or compiler builtin.
	CallConvIntrinsic CallConv = 4
	// CallConvStdcall is Windows 32-bit x86 stdcall convention (//llgo:link stdcall.* / //llgo:stdcall).
	CallConvStdcall CallConv = 5
)

func (c CallConv) String() string {
	switch c {
	case CallConvGo:
		return "go"
	case CallConvC:
		return "c"
	case CallConvAsync:
		return "async"
	case CallConvInternal:
		return "internal"
	case CallConvIntrinsic:
		return "intrinsic"
	case CallConvStdcall:
		return "stdcall"
	default:
		return "unknown"
	}
}

// LoweringPolicy controls how backends map semantic CallConv values onto
// concrete machine ABIs.
type LoweringPolicy uint8

const (
	// PolicyUnifiedCABI lowers both CallConvGo and CallConvC through cabi
	// (llgo-compatible default).
	PolicyUnifiedCABI LoweringPolicy = iota
	// PolicySplitGoFast lowers CallConvC through strict cabi and allows
	// CallConvGo/CallConvInternal to use backend-native fastcc.
	PolicySplitGoFast
)

// UsesCABI reports whether a function with semantic convention cc must use the
// target's C ABI classifier under policy.
func UsesCABI(cc CallConv, policy LoweringPolicy) bool {
	switch cc {
	case CallConvC, CallConvStdcall:
		return true
	case CallConvIntrinsic:
		return false
	case CallConvGo, CallConvInternal, CallConvAsync:
		return policy == PolicyUnifiedCABI
	default:
		return true
	}
}
