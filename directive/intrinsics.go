package directive

// BuiltinOp identifies a compiler-recognized llgo.<name> instruction
// (see doc/design/language-spec.md section 6).
type BuiltinOp uint16

const (
	BuiltinNone BuiltinOp = iota
	BuiltinAESAlloca
	BuiltinSIMD
	BuiltinCStr
	BuiltinAdvance
	BuiltinIndex
	BuiltinAlloca
	BuiltinAllocCStr
	BuiltinAllocaCStr
	BuiltinAllocaCStrs
	BuiltinString
	BuiltinStringData
	BuiltinFuncAddr
	BuiltinFuncPCABI0
	BuiltinKeepAlive
	BuiltinSkip
	BuiltinNoEscape
	BuiltinSyscall
	BuiltinBoolToUint8
	BuiltinInterfaceKindUsed
	BuiltinClosureEnv
	BuiltinPyStr
	BuiltinPyList
	BuiltinPyTuple
	BuiltinSigjmpbuf
	BuiltinSigsetjmp
	BuiltinSiglongjmp
	BuiltinSetjmp
	BuiltinLongjmp
	BuiltinDeferData
	BuiltinUnreachable

	BuiltinAtomicLoad
	BuiltinAtomicStore
	BuiltinAtomicStoreUnordered
	BuiltinAtomicAddRelaxed
	BuiltinAtomicCmpXchg
	BuiltinAtomicCmpXchgOK
	BuiltinAtomicAddReturnNew
	BuiltinAtomicXchg
	BuiltinAtomicAdd
	BuiltinAtomicSub
	BuiltinAtomicAnd
	BuiltinAtomicNand
	BuiltinAtomicOr
	BuiltinAtomicXor
	BuiltinAtomicMax
	BuiltinAtomicMin
	BuiltinAtomicUMax
	BuiltinAtomicUMin

	BuiltinCgoCString
	BuiltinCgoCBytes
	BuiltinCgoGoString
	BuiltinCgoGoStringN
	BuiltinCgoGoBytes
	BuiltinCgoCMalloc
	BuiltinCgoCheckPointer
	BuiltinCgoCgocall

	BuiltinAsm
	BuiltinStackSave

	BuiltinFloat32FromBits
	BuiltinFloat32Bits
	BuiltinFloat64FromBits
	BuiltinFloat64Bits
	BuiltinUMulOverflow
)

var llgoBuiltins = map[string]BuiltinOp{
	"aesAlloca":         BuiltinAESAlloca,
	"simd":              BuiltinSIMD,
	"cstr":              BuiltinCStr,
	"advance":           BuiltinAdvance,
	"index":             BuiltinIndex,
	"alloca":            BuiltinAlloca,
	"allocCStr":         BuiltinAllocCStr,
	"allocaCStr":        BuiltinAllocaCStr,
	"allocaCStrs":       BuiltinAllocaCStrs,
	"string":            BuiltinString,
	"stringData":        BuiltinStringData,
	"funcAddr":          BuiltinFuncAddr,
	"funcPCABI0":        BuiltinFuncPCABI0,
	"keepAlive":         BuiltinKeepAlive,
	"skip":              BuiltinSkip,
	"noescape":          BuiltinNoEscape,
	"syscall":           BuiltinSyscall,
	"boolToUint8":       BuiltinBoolToUint8,
	"interfaceKindUsed": BuiltinInterfaceKindUsed,
	"closureEnv":        BuiltinClosureEnv,
	"pystr":             BuiltinPyStr,
	"pyList":            BuiltinPyList,
	"pyTuple":           BuiltinPyTuple,
	"sigjmpbuf":         BuiltinSigjmpbuf,
	"sigsetjmp":         BuiltinSigsetjmp,
	"siglongjmp":        BuiltinSiglongjmp,
	"setjmp":            BuiltinSetjmp,
	"longjmp":           BuiltinLongjmp,
	"deferData":         BuiltinDeferData,
	"unreachable":       BuiltinUnreachable,

	"atomicLoad":           BuiltinAtomicLoad,
	"atomicStore":          BuiltinAtomicStore,
	"atomicStoreUnordered": BuiltinAtomicStoreUnordered,
	"atomicAddRelaxed":     BuiltinAtomicAddRelaxed,
	"atomicCmpXchg":        BuiltinAtomicCmpXchg,
	"atomicCmpXchgOK":      BuiltinAtomicCmpXchgOK,
	"atomicAddReturnNew":   BuiltinAtomicAddReturnNew,
	"atomicXchg":           BuiltinAtomicXchg,
	"atomicAdd":            BuiltinAtomicAdd,
	"atomicSub":            BuiltinAtomicSub,
	"atomicAnd":            BuiltinAtomicAnd,
	"atomicNand":           BuiltinAtomicNand,
	"atomicOr":             BuiltinAtomicOr,
	"atomicXor":            BuiltinAtomicXor,
	"atomicMax":            BuiltinAtomicMax,
	"atomicMin":            BuiltinAtomicMin,
	"atomicUMax":           BuiltinAtomicUMax,
	"atomicUMin":           BuiltinAtomicUMin,

	"_Cfunc_CString":       BuiltinCgoCString,
	"_Cfunc_CBytes":        BuiltinCgoCBytes,
	"_Cfunc_GoString":      BuiltinCgoGoString,
	"_Cfunc_GoStringN":     BuiltinCgoGoStringN,
	"_Cfunc_GoBytes":       BuiltinCgoGoBytes,
	"_Cfunc__CMalloc":      BuiltinCgoCMalloc,
	"_cgoCheckPointer":     BuiltinCgoCheckPointer,
	"_cgo_runtime_cgocall": BuiltinCgoCgocall,

	"asm":       BuiltinAsm,
	"stackSave": BuiltinStackSave,

	"float32FromBits": BuiltinFloat32FromBits,
	"float32Bits":     BuiltinFloat32Bits,
	"float64FromBits": BuiltinFloat64FromBits,
	"float64Bits":     BuiltinFloat64Bits,
	"umulOverflow":    BuiltinUMulOverflow,
}

// LookupLLGoBuiltin looks up an llgo.<name> compiler instruction by the suffix
// after "llgo.".
func LookupLLGoBuiltin(name string) (BuiltinOp, bool) {
	op, ok := llgoBuiltins[name]
	return op, ok
}

// LLVMIntrinsicSpec describes a portable LLVM intrinsic allowed via llvm.<name>.
type LLVMIntrinsicSpec struct {
	BaseName  string
	ImmArgIdx []int // Parameter indices that must be compile-time constants (immarg)
}

var supportedLLVMIntrinsics = map[string]LLVMIntrinsicSpec{
	"llvm.abs":                {BaseName: "llvm.abs", ImmArgIdx: []int{1}},
	"llvm.bitreverse":         {BaseName: "llvm.bitreverse"},
	"llvm.bswap":              {BaseName: "llvm.bswap"},
	"llvm.ctlz":               {BaseName: "llvm.ctlz", ImmArgIdx: []int{1}},
	"llvm.cttz":               {BaseName: "llvm.cttz", ImmArgIdx: []int{1}},
	"llvm.ctpop":              {BaseName: "llvm.ctpop"},
	"llvm.fshl":               {BaseName: "llvm.fshl"},
	"llvm.fshr":               {BaseName: "llvm.fshr"},
	"llvm.smax":               {BaseName: "llvm.smax"},
	"llvm.smin":               {BaseName: "llvm.smin"},
	"llvm.umax":               {BaseName: "llvm.umax"},
	"llvm.umin":               {BaseName: "llvm.umin"},
	"llvm.sadd.sat":           {BaseName: "llvm.sadd.sat"},
	"llvm.uadd.sat":           {BaseName: "llvm.uadd.sat"},
	"llvm.ssub.sat":           {BaseName: "llvm.ssub.sat"},
	"llvm.usub.sat":           {BaseName: "llvm.usub.sat"},
	"llvm.sshl.sat":           {BaseName: "llvm.sshl.sat"},
	"llvm.ushl.sat":           {BaseName: "llvm.ushl.sat"},
	"llvm.sadd.with.overflow": {BaseName: "llvm.sadd.with.overflow"},
	"llvm.uadd.with.overflow": {BaseName: "llvm.uadd.with.overflow"},
	"llvm.ssub.with.overflow": {BaseName: "llvm.ssub.with.overflow"},
	"llvm.usub.with.overflow": {BaseName: "llvm.usub.with.overflow"},
	"llvm.smul.with.overflow": {BaseName: "llvm.smul.with.overflow"},
	"llvm.umul.with.overflow": {BaseName: "llvm.umul.with.overflow"},
	"llvm.fabs":               {BaseName: "llvm.fabs"},
	"llvm.sqrt":               {BaseName: "llvm.sqrt"},
	"llvm.sin":                {BaseName: "llvm.sin"},
	"llvm.cos":                {BaseName: "llvm.cos"},
	"llvm.exp":                {BaseName: "llvm.exp"},
	"llvm.exp2":               {BaseName: "llvm.exp2"},
	"llvm.log":                {BaseName: "llvm.log"},
	"llvm.log2":               {BaseName: "llvm.log2"},
	"llvm.log10":              {BaseName: "llvm.log10"},
	"llvm.pow":                {BaseName: "llvm.pow"},
	"llvm.powi":               {BaseName: "llvm.powi"},
	"llvm.fma":                {BaseName: "llvm.fma"},
	"llvm.fmuladd":            {BaseName: "llvm.fmuladd"},
	"llvm.floor":              {BaseName: "llvm.floor"},
	"llvm.ceil":               {BaseName: "llvm.ceil"},
	"llvm.trunc":              {BaseName: "llvm.trunc"},
	"llvm.rint":               {BaseName: "llvm.rint"},
	"llvm.nearbyint":          {BaseName: "llvm.nearbyint"},
	"llvm.round":              {BaseName: "llvm.round"},
	"llvm.roundeven":          {BaseName: "llvm.roundeven"},
	"llvm.copysign":           {BaseName: "llvm.copysign"},
	"llvm.minnum":             {BaseName: "llvm.minnum"},
	"llvm.maxnum":             {BaseName: "llvm.maxnum"},
	"llvm.minimum":            {BaseName: "llvm.minimum"},
	"llvm.maximum":            {BaseName: "llvm.maximum"},
	"llvm.fptosi.sat":         {BaseName: "llvm.fptosi.sat"},
	"llvm.fptoui.sat":         {BaseName: "llvm.fptoui.sat"},
	"llvm.memcpy":             {BaseName: "llvm.memcpy", ImmArgIdx: []int{3}},
	"llvm.memcpy.inline":      {BaseName: "llvm.memcpy.inline", ImmArgIdx: []int{2, 3}},
	"llvm.memmove":            {BaseName: "llvm.memmove", ImmArgIdx: []int{3}},
	"llvm.memset":             {BaseName: "llvm.memset", ImmArgIdx: []int{3}},
	"llvm.memset.inline":      {BaseName: "llvm.memset.inline", ImmArgIdx: []int{2, 3}},
}

// LookupLLVMIntrinsic checks whether name (either a base name like "llvm.fshl"
// or an explicit overload like "llvm.fshl.i8") belongs to the supported
// portable LLVM intrinsic set.
func LookupLLVMIntrinsic(name string) (LLVMIntrinsicSpec, bool) {
	if spec, ok := supportedLLVMIntrinsics[name]; ok {
		return spec, true
	}
	// Strip trailing overload suffixes (e.g. ".i32", ".f64", ".p0.p0.i64").
	for i := len(name) - 1; i > len("llvm."); i-- {
		if name[i] == '.' {
			if spec, ok := supportedLLVMIntrinsics[name[:i]]; ok {
				return spec, true
			}
		}
	}
	return LLVMIntrinsicSpec{}, false
}

// IsAllowlistedNonBlockingC reports whether a C symbol name is proven pure-leaf
// and non-blocking so it may bypass the default enterC/exitC wrapper.
func IsAllowlistedNonBlockingC(sym string) bool {
	switch sym {
	case "sqrt", "sqrtf", "sin", "sinf", "cos", "cosf", "tan", "tanf",
		"exp", "expf", "log", "logf", "pow", "powf", "fabs", "fabsf",
		"floor", "floorf", "ceil", "ceilf", "trunc", "truncf", "fma", "fmaf",
		"memcpy", "memmove", "memset", "memcmp", "memchr", "strlen", "strcmp", "strncmp":
		return true
	default:
		return false
	}
}
