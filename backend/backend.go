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
	Sym                 string // Physical symbol name (e.g. "main.main", "puts", "sqrt")
	GoName              string // Unqualified Go name
	ParamTypes          []hir.TypeID
	ResultTypes         []hir.TypeID
	LinkNamespace       directive.LinkNamespace
	CallConv            cabi.CallConv
	ABI                 *cabi.Signature
	VariadicC           bool
	IsExternal          bool
	HasClosureEnv       bool         // Param 0 is hidden closure *funcval (.env), passed via swiftself on native
	AvailableExternally bool         // Cross-package inlineable body emitted with available_externally linkage
	NoInline            bool         // //go:noinline directive or FMV-outlined target-feature guard
	NoNormalSafepoint   bool         // Proven whole-program non-GC-safepoint on normal return (2B precise GC)
	IsCoro              bool         // Stackless native coroutine body (extra tls/frame prefix args)
	IsCoroResume        bool         // Coroutine uniform resume trampoline
	IsCoroCold          bool         // Cold split resume state-machine body (F$rescoro): OptimizeForSize + Cold
	TargetFeatures      string       // ADR-07 MIR FMV: LLVM "target-features" attribute (e.g. "+avx2,+avx")
	WasmImportModule    string       // //go:wasmimport <module> <name>
	WasmImportName      string       // //go:wasmimport <module> <name>
	WasmExportName      string       // //go:wasmexport <name>
	NoEscapeParamMask   uint64       // Bitmask of pointer params proven not to escape provenance (bit 63 = .env self)
	Synthetic           bool         // Compiler-synthesized runtime/metadata func (skip Go GC shadow stack/debug/inline hints)
	LinkOnceODR         bool         // Explicit LinkOnceODR linkage (deduplicated across TUs/shards)
	Weak                bool         // Explicit WeakAny linkage (overridable by strong definition at link time)
	Internal            bool         // Explicit Internal linkage (TU-local helper/ctor)
	Hidden              bool         // Explicit hidden visibility (Mach-O/ELF)
	NoUnwind            bool         // Proven non-unwinding (C/leaf runtime helper)
	OptForSize          bool         // Optimize for size (-Os)
	FramePointerAll     bool         // Preserve frame pointer unconditionally (runtime.main / runtime.goexit)
	StartupSection      bool         // Place in .text.startup / __TEXT,__text_startup
	CtorPriority        uint16       // Non-zero => emit into global ctors table with this priority (65534 pkg, 65535 lib)
	HasUnsafeOp         bool         // Pre-lowering fact: function uses unsafe pointer/slice ops (gates Go TBAA)
	HasCallerIntrospect bool         // Pre-lowering fact: function calls runtime.Caller*/Stack (must not inline)
	InlineHint          bool         // Pre-lowering opt hint: emit InlineHint attribute
	HugeInit            bool         // Pre-lowering opt hint: huge package init (>2500 pre-lower values)
	MedInit             bool         // Pre-lowering opt hint: medium package init (>64 pre-lower values)
	GiantSetjmp         bool         // Pre-lowering opt hint: large SJLJ function (>500 pre-lower values)
	GiantSingleBB       bool         // Pre-lowering opt hint: single basic block >4000 pre-lower values
	CSRetType           hir.TypeID   // Non-zero => param 0 is C ABI sret(CSRetType) (already prepended in ParamTypes & call args)
	CByValTypes         []hir.TypeID // Optional parallel to ParamTypes: non-zero => param i has C ABI byval(CByValTypes[i])
	EHBodyBlock         uint32       // Non-zero => MIR block ID of defer.body (DWARF EH prologue exclusion)
	EHUnwindBlock       uint32       // Non-zero => MIR block ID of defer.unwind (DWARF landingpad / SJLJ volatile allocas)
	CoroHasDefer        bool         // True when coroutine/resume body has an active defer unwind chain
}

// GlobalLinkage specifies symbol visibility and linker deduplication for a GlobalDecl.
type GlobalLinkage uint8

const (
	GlobalExternal    GlobalLinkage = iota // ExternalLinkage (or WeakAny/Common if CoalesceLink && zero-init)
	GlobalInternal                         // InternalLinkage (TU-local symbol, valid base for RelocRel32)
	GlobalPrivate                          // PrivateLinkage (assembler-local anonymous data)
	GlobalLinkOnceODR                      // LinkOnceODRLinkage (linker deduplicated across TUs/shards)
)

// GlobalRelocKind identifies how a static relocation inside GlobalDecl.InitBytes is encoded.
type GlobalRelocKind uint8

const (
	RelocAbsPtr GlobalRelocKind = iota // Pointer-sized address: (&TargetSym + Addend) or (&TargetStr)
	RelocRel32                         // 32-bit relative offset: int32((&TargetSym + Addend) - (&RelBaseSym + RelBaseAddend))
)

// GlobalReloc records a static pointer or relative-offset relocation inside GlobalDecl.InitBytes.
type GlobalReloc struct {
	Offset        uint32
	Kind          GlobalRelocKind // RelocAbsPtr (default) or RelocRel32
	TargetSym     string          // Non-empty: address of a global variable or function symbol
	TargetStr     string          // Non-empty: address of constant C string literal bytes (null-terminated)
	Addend        int64           // Optional byte offset added to TargetSym
	RelBaseSym    string          // For RelocRel32: base symbol (empty => self global)
	RelBaseAddend int64           // For RelocRel32: byte offset added to RelBaseSym
	TargetIsFunc  bool            // True when TargetSym refers to a function (important on Wasm/ELF/Kova)
}

// GlobalDecl describes a package-level, imported, or compiler-synthesized global variable.
type GlobalDecl struct {
	Sym          string
	Type         hir.TypeID // HIR type (0 => raw byte blob sized by len(InitBytes))
	IsExternal   bool
	ExternWeak   bool          // When IsExternal is true, emit extern_weak linkage (nil if undefined at link time)
	CoalesceLink bool          // Go-owned 2-arg //go:linkname variable (zero-init coalesces across packages)
	Linkage      GlobalLinkage // External (default), Internal, Private, LinkOnceODR
	ReadOnly     bool          // Constant .rodata global
	UnnamedAddr  bool          // Address-insignificant constant (linker mergeable)
	Hidden       bool          // Hidden visibility on Mach-O/ELF
	Align        uint32        // Explicit byte alignment (0 = natural alignment of Type)
	InitBytes    []byte        // Optional static little-endian constant initializer
	InitRelocs   []GlobalReloc // Optional pointer/rel32 relocations inside InitBytes
}

// GlobalSymRef identifies a constant pointer to a GlobalDecl plus optional byte offset.
type GlobalSymRef struct {
	Sym    string
	Addend int64
}

// VTableDecl describes a concrete-to-interface method dispatch table.
type VTableDecl struct {
	Sym                 string
	ConcreteSym         string
	ConcreteType        hir.TypeID
	TypeHash            uint64
	Methods             []string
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
	HasCCallback     bool     // Whole-program fact: build registers >=1 C->Go callback (gates C-boundary unwind fence)

	// Pre-lowered RTTI / vtable / GC descriptor symbol tables populated by mir/lower.
	// When RTTILowered is true, backends resolve rtypes, vtables, gcdata, and gcelem
	// directly from these tables instead of synthesizing RTTI metadata internally.
	RTTILowered     bool
	OpsLowered      bool           // High-level container/interface/cmp/convert ops lowered to Core-IR by mir/lower
	CABILowered     bool           // Aggregate C-ABI pack/unpack lowered to Core-IR by mir/lower
	DeferLowered    bool           // Defer/panic/recover/SJLJ ops lowered to Core-IR by mir/lower
	GCShadowLowered bool           // Opt-in 2B GC shadow-stack lowered to Core-IR by mir/lower
	RTypeRefs       []GlobalSymRef // Indexed by hir.TypeID: &wrapGV + metaSize
	VTableRefs      []GlobalSymRef // Indexed by VTables index: &vtGV or &wrapGV + metaSize
	GCDataRefs      []string       // Indexed by hir.TypeID: __llgo2_gcdata.* symbol
	GCElemRefs      []string       // Indexed by hir.TypeID: __llgo2_gcelem.* symbol
}

// Options controls code generation and output formats.
type Options struct {
	OptLevel          OptLevel
	EmitObject        bool
	EmitIR            bool
	EmitBitcode       bool
	EnableLTO         bool // C + Go joint ThinLTO via in-process LLVM 22 LTO
	DebugInfo         bool
	FunctionSections  bool
	FloatToUint32Sat  bool                // -gcflags=-d=converthash=qy: saturate float->uint32 (fcvtzu) instead of int64 trunc
	GOROOTMinor       int                 // Target GOROOT minor version (e.g. 22..27; 0 defaults to 27)
	PGOProfile        string              // -pgo=<file.profdata>: LLVM IR PGO profile for optimization
	PGOGenDir         string              // -pgo-gen=<dir>: LLVM IR PGO instrumentation output directory
	Sanitizer         string              // "", "address" (-asan), "thread" (-race)
	ForceLineTables   bool                // emit DWARF LineTablesOnly even on bitcode/LTO builds (for -pclntab=external)
	DisableLineTables bool                // omit DWARF LineTablesOnly when DebugInfo is false (for -pclntab=none)
	WPDTargets        map[string][]string // optional closed-world guarded WPD table (ifaceKey#slot -> 1..2 target syms)
}

// Result holds the in-memory outputs of compiling one Unit.
type Result struct {
	Object  []byte
	Bitcode []byte
	IR      string
	PCLN    []byte // Optional precomputed LPCLN1 metadata for backends without DWARF .debug_line
}

// Backend compiles a Low-MIR Unit into machine code, bitcode, or IR.
type Backend interface {
	CompileUnit(unit *Unit, opts Options) (*Result, error)
	Close() error
}

// CacheKeyer is optionally implemented by Backends to return a stable cache
// discriminator (e.g. "llvm", "tier0", "kova") so switching backends never
// reuses object files built by a different backend in a shared build cache.
type CacheKeyer interface {
	BackendCacheKey(spec *target.Spec) string
}

// LLCompiler is optionally implemented by Backends that can compile portable
// textual LLVM IR (.ll) directly to machine code (used for Plan 9 .s assembly).
type LLCompiler interface {
	CompileLL(llText string, opts Options) (*Result, error)
}

// LTOLinker is optionally implemented by Backends that support in-process
// parallel ThinLTO across Go and C/C++ bitcode files, outputting native
// object files ready for the platform linker.
type LTOLinker interface {
	LinkThinLTO(bcPaths []string, outDir, cacheDir string, optLevel OptLevel, wpdTargets map[string][]string) ([]string, error)
}

// KBCThinLTOLinker is optionally implemented by Backends whose ThinLTO
// pipeline consumes Kova KBC (`KBC\0`) modules rather than LLVM bitcode,
// so the driver keeps C/CGo runtime units as native objects instead of
// clang `-flto=thin` bitcode.
type KBCThinLTOLinker interface {
	LTOLinker
	UsesKBCThinLTO() bool
}
