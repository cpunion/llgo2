// Package backend defines the target- and implementation-agnostic code
// generation interfaces shared by Pure-Go Tier-0 and the self-owned LLVM 22
// backend (backend/llvm).
package backend

import (
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// OptLevel selects optimization level for backend code generation.
type OptLevel uint8

const (
	OptO0 OptLevel = iota
	OptO1
	OptO2
	OptO3
	OptOs
	OptOz
)

// FuncDecl describes a function signature (either external C/runtime/imported
// symbol or locally defined Go function) included in a compilation unit.
type FuncDecl struct {
	Sym           string // Physical symbol name (e.g. "main.main", "puts", "sqrt")
	GoName        string // Unqualified Go name
	ParamTypes    []hir.TypeID
	ResultTypes   []hir.TypeID
	LinkNamespace directive.LinkNamespace
	CallConv      cabi.CallConv
	ABI           *cabi.Signature
	VariadicC     bool
	IsExternal          bool
	HasClosureEnv       bool // Param 0 is hidden closure *funcval (.env), passed via swiftself on native
	AvailableExternally bool   // Cross-package inlineable body emitted with available_externally linkage
	NoInline            bool   // //go:noinline directive or FMV-outlined target-feature guard
	NoNormalSafepoint   bool   // Proven whole-program non-GC-safepoint on normal return (2B precise GC)
	IsCoro              bool   // Stackless native coroutine body (extra tls/frame prefix args)
	IsCoroResume        bool   // Coroutine uniform resume trampoline
	IsCoroCold          bool   // Cold split resume state-machine body (F$rescoro): OptimizeForSize + Cold
	TargetFeatures      string // ADR-07 MIR FMV: LLVM "target-features" attribute (e.g. "+avx2,+avx")
	WasmImportModule    string // //go:wasmimport <module> <name>
	WasmImportName      string // //go:wasmimport <module> <name>
	WasmExportName      string // //go:wasmexport <name>
	NoEscapeParamMask   uint64 // Bitmask of pointer params proven not to escape provenance (bit 63 = .env self)
}

// GlobalReloc records a static pointer relocation inside GlobalDecl.InitBytes.
type GlobalReloc struct {
	Offset    uint32
	TargetSym string // Non-empty: address of another global variable
	TargetStr string // Non-empty: address of constant string literal bytes
}

// GlobalDecl describes a package-level or imported global variable.
type GlobalDecl struct {
	Sym          string
	Type         hir.TypeID
	IsExternal   bool
	CoalesceLink bool          // Go-owned 2-arg //go:linkname variable (zero-init coalesces across packages)
	InitBytes    []byte        // Optional static little-endian constant initializer
	InitRelocs   []GlobalReloc // Optional pointer relocations inside InitBytes
}

// VTableDecl describes a concrete-to-interface method dispatch table.
type VTableDecl struct {
	Sym            string
	ConcreteSym    string
	ConcreteType   hir.TypeID
	TypeHash       uint64
	Methods        []string
	AllMethodNames      []string
	AllMethodSyms       []string
	AllMethodDirectSyms []string
}

// TypeGCInfo carries precomputed exact GC pointer metadata for a HIR type.
type TypeGCInfo struct {
	PtrData int64
	Bitmap  uint64
}

// RuntimeInitFlags bitmask (Stage 4 pay-for-what-you-use tiered runtime init).
// When RuntimeInitPruned is 0 (default zero value), all runtime init hooks are emitted.
const (
	RuntimeInitPruned      uint8 = 1 << 0
	RuntimeUsesAlloc       uint8 = 1 << 1
	RuntimeUsesConcurrency uint8 = 1 << 2
	RuntimeUsesArgs        uint8 = 1 << 3
	RuntimeUsesPanic       uint8 = 1 << 4
)

// Unit is one self-contained compilation unit lowered to Low-MIR and handed to
// a Backend in a single batch call.
type Unit struct {
	PkgPath          string
	Target           *target.Spec
	Types            []hir.TypeDesc
	Strings          []string     // Package string table (indexed by hir.StrID) for RTTI names/tags
	Files            []string     // Deduplicated source/directive filenames (1-based index in Line>>20)
	TypeGC           []TypeGCInfo // Parallel to Types: exact ptrdata + 64-word bitmap
	Globals          []GlobalDecl
	Decls            []FuncDecl
	VTables          []VTableDecl
	Funcs            []*mir.Func
	EntryMain        string   // Non-empty when this unit synthesizes C main()
	EntryMainIsCoro  bool     // True when EntryMain is a $spawn symbol driven by __llgo2_sched_run()
	RuntimeInitFlags uint8    // Tiered runtime init bitmask (RuntimeInitPruned | RuntimeUses*)
	InitSyms         []string // Ordered package init() symbols invoked before EntryMain
}

// Options controls code generation and output formats.
type Options struct {
	OptLevel         OptLevel
	EmitObject       bool
	EmitIR           bool
	EmitBitcode      bool
	EnableLTO        bool // C + Go joint ThinLTO via in-process LLVM 22 LTO
	DebugInfo        bool
	FunctionSections bool
	FloatToUint32Sat bool   // -gcflags=-d=converthash=qy: saturate float->uint32 (fcvtzu) instead of int64 trunc
	GOROOTMinor      int    // Target GOROOT minor version (e.g. 22..27; 0 defaults to 27)
	PGOProfile        string // -pgo=<file.profdata>: LLVM IR PGO profile for optimization
	PGOGenDir         string // -pgo-gen=<dir>: LLVM IR PGO instrumentation output directory
	Sanitizer         string // "", "address" (-asan), "thread" (-race)
	ForceLineTables   bool                // emit DWARF LineTablesOnly even on bitcode/LTO builds (for -pclntab=external)
	DisableLineTables bool                // omit DWARF LineTablesOnly when DebugInfo is false (for -pclntab=none)
	WPDTargets        map[string][]string // optional closed-world guarded WPD table (ifaceKey#slot -> 1..2 target syms)
}

// Result holds the in-memory outputs of compiling one Unit.
type Result struct {
	Object  []byte
	Bitcode []byte
	IR      string
}

// Backend compiles a Low-MIR Unit into machine code, bitcode, or IR.
type Backend interface {
	CompileUnit(unit *Unit, opts Options) (*Result, error)
	Close() error
}

// LLCompiler is optionally implemented by Backends that can compile portable
// textual LLVM IR (.ll) directly to machine code (used for Plan 9 .s assembly).
type LLCompiler interface {
	CompileLL(llText string, opts Options) (*Result, error)
}

// LTOLinker is optionally implemented by Backends that support in-process
// parallel ThinLTO across Go and C/C++ LLVM bitcode files, outputting native
// object files ready for the platform linker.
type LTOLinker interface {
	LinkThinLTO(bcPaths []string, outDir, cacheDir string, optLevel OptLevel, wpdTargets map[string][]string) ([]string, error)
}
