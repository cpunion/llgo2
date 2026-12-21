package directive

import "strings"

// BuiltinOp identifies a minimal, compiler-recognized builtin instruction:
//   - user-facing llgo.*: asm, syscall
//   - compiler/runtime internal llgointernal.*: funcAddr, funcPCABI0
//   - compiler-emitted internal MIR op: BuiltinInternalKeepAlive (not user-linkable)
//
// All hardware/math/arch operations use dynamic llvm.<any> intrinsics; C/Go
// string/pointer/atomic/layout operations use Go 1.20-1.28 stdlib primitives.
//
// Numeric values MUST stay synchronized with backend/llvm/cshim_internal.h.
type BuiltinOp uint16

const (
	BuiltinNone              BuiltinOp = 0
	BuiltinAsm               BuiltinOp = 1
	BuiltinSyscall           BuiltinOp = 2
	BuiltinFuncAddr          BuiltinOp = 3
	BuiltinFuncPCABI0        BuiltinOp = 4
	BuiltinInternalKeepAlive BuiltinOp = 5 // Internal MIR op for //go:uintptrescapes (not user-linkable)
)

var llgoBuiltins = map[string]BuiltinOp{
	"asm":     BuiltinAsm,
	"syscall": BuiltinSyscall,
}

var llgoInternalBuiltins = map[string]BuiltinOp{
	"funcAddr":   BuiltinFuncAddr,
	"funcPCABI0": BuiltinFuncPCABI0,
}

// LookupLLGoBuiltin looks up a user-facing llgo.<name> compiler instruction
// (only llgo.asm and llgo.syscall).
func LookupLLGoBuiltin(name string) (BuiltinOp, bool) {
	op, ok := llgoBuiltins[name]
	return op, ok
}

// LookupLLGoInternalBuiltin looks up a compiler/runtime internal
// llgointernal.<name> instruction (funcAddr, funcPCABI0).
func LookupLLGoInternalBuiltin(name string) (BuiltinOp, bool) {
	op, ok := llgoInternalBuiltins[name]
	return op, ok
}

// LLVMIntrinsicSpec describes an LLVM intrinsic referenced via llvm.<name>.
// Under ADR-05, llgo2 dynamically supports ALL LLVM 22 intrinsics (portable and
// target-specific: llvm.aarch64.*, llvm.x86.*, llvm.wasm.*, llvm.riscv.*, etc.)
// resolved via llvm::Intrinsic::lookupIntrinsicID in the LLVM 22 backend.
type LLVMIntrinsicSpec struct {
	BaseName  string
	ImmArgIdx []int // Known immarg indices (backend also validates via LLVM 22 IIT table)
}

var knownLLVMIntrinsicImmArgs = map[string][]int{
	"llvm.abs":           {1},
	"llvm.ctlz":          {1},
	"llvm.cttz":          {1},
	"llvm.memcpy":        {3},
	"llvm.memcpy.inline": {2, 3},
	"llvm.memmove":       {3},
	"llvm.memset":        {3},
	"llvm.memset.inline": {2, 3},
}

func isValidLLVMIntrinsicName(name string) bool {
	if !strings.HasPrefix(name, "llvm.") || len(name) <= len("llvm.") {
		return false
	}
	if name[len(name)-1] == '.' {
		return false
	}
	prevDot := false
	for i := len("llvm."); i < len(name); i++ {
		c := name[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		prevDot = false
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// LookupLLVMIntrinsic validates an llvm.<name> intrinsic symbol (portable or
// target-specific, base name or explicit overload like "llvm.fshl.i8" or
// "llvm.aarch64.crc32cb") and returns its LLVMIntrinsicSpec.
func LookupLLVMIntrinsic(name string) (LLVMIntrinsicSpec, bool) {
	if !isValidLLVMIntrinsicName(name) {
		return LLVMIntrinsicSpec{}, false
	}
	if imm, ok := knownLLVMIntrinsicImmArgs[name]; ok {
		return LLVMIntrinsicSpec{BaseName: name, ImmArgIdx: imm}, true
	}
	// Strip known trailing overload suffixes (e.g. ".i32", ".f64", ".p0") to
	// expose the canonical base name when recognized.
	for i := len(name) - 1; i > len("llvm."); i-- {
		if name[i] == '.' {
			prefix := name[:i]
			if imm, ok := knownLLVMIntrinsicImmArgs[prefix]; ok {
				return LLVMIntrinsicSpec{BaseName: prefix, ImmArgIdx: imm}, true
			}
		}
	}
	// Strip single trailing LLVM type overload suffix (.i8/.i16/.i32/.i64/.f32/.f64/.v...)
	// for BaseName display while keeping full resolution dynamic in LLVM 22.
	base := name
	for {
		dot := strings.LastIndexByte(base, '.')
		if dot <= len("llvm.") {
			break
		}
		seg := base[dot+1:]
		if isLLVMOverloadSuffix(seg) {
			base = base[:dot]
			continue
		}
		break
	}
	return LLVMIntrinsicSpec{BaseName: base}, true
}

func isLLVMOverloadSuffix(seg string) bool {
	if len(seg) < 2 {
		return false
	}
	switch seg[0] {
	case 'i', 'f', 'p':
		for i := 1; i < len(seg); i++ {
			if seg[i] < '0' || seg[i] > '9' {
				return false
			}
		}
		return true
	case 'v':
		// e.g. v4i32, v2f64, nxv4i32
		return seg[1] >= '0' && seg[1] <= '9'
	}
	return false
}

// IsAllowlistedNonBlockingC reports whether a C symbol name is proven pure-leaf
// and non-blocking so it may bypass the default Per-M TLS enter/exit wrapper
// (ADR-09 Tier 0: zero extra instructions).
func IsAllowlistedNonBlockingC(sym string) bool {
	switch sym {
	case "sqrt", "sqrtf", "sin", "sinf", "cos", "cosf", "tan", "tanf",
		"asin", "asinf", "acos", "acosf", "atan", "atanf", "atan2", "atan2f",
		"sinh", "cosh", "tanh", "hypot", "fmod", "fmodf", "copysign", "ldexp", "frexp",
		"exp", "expf", "exp2", "log", "logf", "log2", "log10", "pow", "powf",
		"fabs", "fabsf", "floor", "floorf", "ceil", "ceilf", "trunc", "truncf",
		"round", "roundf", "fma", "fmaf",
		"abs", "labs", "llabs",
		"atoi", "atol", "atoll", "strtol", "strtoll", "strtoul", "strtoull", "strtod", "strtof",
		"memcpy", "memmove", "memset", "memcmp", "memchr",
		"strlen", "strnlen", "strcmp", "strncmp", "strchr", "strrchr", "strstr", "strcpy", "strncpy",
		"malloc", "calloc", "realloc", "free":
		return true
	default:
		return false
	}
}

// IsNoCFenceC reports whether a C symbol must NEVER be wrapped in a cold
// C-boundary unwind fence or helper trampoline:
//   - returns_twice / stack-splitting primitives (`setjmp`, `_setjmp`,
//     `sigsetjmp`, `__sigsetjmp`, `_setjmpex`, `__llgo2_setjmp`, `vfork`,
//     `getcontext`) capture the direct caller's stack frame; invoking them
//     through a cold `$cfence` wrapper records a dead frame and causes UB/SIGSEGV.
//   - non-local jump / context-switch primitives (`longjmp`, `_longjmp`,
//     `siglongjmp`, `__llgo2_longjmp`, `setcontext`, `swapcontext`, `makecontext`)
//     bypass normal return and cannot call back into Go.
func IsNoCFenceC(sym string) bool {
	switch sym {
	case "setjmp", "_setjmp", "sigsetjmp", "__sigsetjmp", "_setjmpex", "__llgo2_setjmp",
		"longjmp", "_longjmp", "siglongjmp", "__llgo2_longjmp",
		"vfork", "getcontext", "setcontext", "swapcontext", "makecontext":
		return true
	default:
		return false
	}
}
