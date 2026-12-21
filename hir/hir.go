// Package hir implements llgo2's Unified HIR (.llgounified): a compact,
// indexed, typed intermediate representation generated directly from
// syntax + types2 + FrontMeta.
//
// Unified HIR serves a dual role:
//  1. On-disk incremental package cache with O(1) lazy body decoding (inline
//     bodies and generic templates are decoded only when demanded).
//  2. Direct input to Flat Arena Go-MIR construction (eliminating x/tools/go/ssa
//     from the compiler hot path).
package hir

import (
	"strings"

	"github.com/xgo-dev/llgo2/directive"
)

// FormatMagic and FormatVersion identify the .llgounified binary container.
const (
	FormatMagic   = "LL2HIR\x00\x05"
	FormatVersion = uint32(9)
)

// StrID indexes into Package.Strings (deduplicated UTF-8 table).
type StrID uint32

// TypeID indexes into Package.Types.
type TypeID uint32

// FuncID indexes into Package.Funcs.
type FuncID uint32

// GlobalID indexes into Package.Globals.
type GlobalID uint32

// SummaryFlags captures interprocedural function facts computed once and
// stored in Section 2 of .llgounified for 100% cache-invariant incremental builds.
type SummaryFlags uint32

const (
	FlagMaySuspend      SummaryFlags = 1 << iota // May suspend (Async coroutine ABI)
	_                                            // Reserved bit (.llgounified compatibility)
	FlagNoInline                                 // //go:noinline
	FlagNoSplit                                  // //go:nosplit
	FlagNoEscape                                 // //go:noescape
	FlagNonBlocking                              // //llgo:nonblocking or compiler leaf allowlist
	FlagLoopPreempt                              // Contains loop requiring strip-mining / backedge preemption
	FlagHasBody                                  // Has Go body in this package
	FlagExportableBody                           // Body stored in Section 3 (inlineable or generic template)
	FlagGeneric                                  // Parameterized generic template
	FlagVariadicC                                // C variadic (__llgo_va_list) calling convention
	FlagIsInit                                   // Package init function
	FlagUintptrEscapes                           // //go:uintptrescapes
	FlagNoInterface                              // //go:nointerface
	FlagWasmExport                               // //go:wasmexport <name>
	FlagExport                                   // //export <name>
	FlagIsMethod                                 // Method with receiver (distinguishes M() from package func M(r))
)

// TypeKind classifies canonical HIR types.
type TypeKind uint8

const (
	TypeInvalid TypeKind = iota
	TypeVoid
	TypeBool
	TypeInt
	TypeInt8
	TypeInt16
	TypeInt32
	TypeInt64
	TypeUint
	TypeUint8
	TypeUint16
	TypeUint32
	TypeUint64
	TypeUintptr
	TypeFloat32
	TypeFloat64
	TypeString
	TypeUnsafePtr
	TypePointer
	TypeSlice
	TypeArray
	TypeStruct
	TypeInterface
	TypeSignature
	TypeMap
	TypeChan
	TypeTuple
	TypeComplex64
	TypeComplex128
	TypeVector // ADR-07: First-class SIMD vector/mask (<Len x Elem>; IsMask distinguishes masks)
)

// FieldDesc describes one struct field in canonical layout order.
type FieldDesc struct {
	Name     StrID
	Type     TypeID
	Offset   int64
	Tag      StrID
	Embedded bool
}

// TypeDesc is a canonical target-aware type descriptor in Section 1.
type TypeDesc struct {
	Kind        TypeKind
	Name        StrID
	Size        int64
	Align       int64
	PtrBytes    int64
	HasPointers bool
	CallConv    directive.CallConv
	Key         TypeID // Map key type (TypeMap only)
	Elem        TypeID
	Len         int64
	IsMask      bool
	Fields      []FieldDesc
	Methods     []StrID  // Method names on concrete/pointer types for abi.UncommonType (exported-first, sorted)
	MethodTypes []TypeID // Parallel receiver-less TypeSignature IDs for abi.Method.Mtyp
}

// GlobalReloc records a static pointer relocation inside GlobalDesc.InitBytes.
type GlobalReloc struct {
	Offset    uint32
	TargetSym StrID // Non-zero: address of another global symbol in this package
	TargetStr StrID // Non-zero: address of a constant string literal's bytes
}

// GlobalDesc describes a package-level variable in Section 1.
type GlobalDesc struct {
	ID           GlobalID
	Name         StrID
	Sym          StrID
	Type         TypeID
	Extern       bool
	CoalesceLink bool // Go-owned 2-arg //go:linkname variable (zero-init coalesces across packages)
	Locality     directive.Locality
	InitBytes    []byte        // Optional static little-endian constant initializer bytes
	InitRelocs   []GlobalReloc // Optional pointer relocations inside InitBytes
}

// FuncSummary is the fixed-stride Section 2 entry for one function or method.
type FuncSummary struct {
	ID              FuncID
	Name            StrID
	Sym             StrID // Physical link symbol (e.g. "pkg.Func", "pkg.(*T).M", "sqrt")
	SigType         TypeID
	ParamNames      []StrID
	ParamTypes      []TypeID
	ResultTypes     []TypeID
	Flags           SummaryFlags
	InlineCost      uint16
	StaticParamMask uint64 // Bitmask of function parameters eligible for static plain specialization
	LinkNamespace   directive.LinkNamespace
	LinkSymbol      StrID
	BuiltinOp       directive.BuiltinOp
	Line            uint32 // Packed (fileIdx<<20)|relLine (1-based index into Package.Files)
	BodyOffset      uint32 // Byte offset in Section 3 (0 if no lazy body stored)
	BodyLen         uint32 // Byte length in Section 3
}

// StmtKind classifies structured HIR statements stored in lazy bodies.
type StmtKind uint8

const (
	StmtNop        StmtKind = iota
	StmtAssign              // Assign to local variable (LocalIdx = Expr)
	StmtAssignAddr          // Store into addressable target (Target = Expr)
	StmtReturn              // Return Expr (or multi-return Results)
	StmtIf
	StmtFor
	StmtExpr
	StmtDefer
	StmtGo
	StmtBreak
	StmtContinue
	StmtChanSend // Channel send statement: Target <- Expr
	StmtYield    // Cooperative coroutine yield (used by blocking select)
	StmtLabel        // Labeled statement target (Label + Body)
	StmtGoto         // Unconditional jump to Label
	StmtReallocLocal // Re-allocate fresh heap cell for escaping loop local (optional Expr copies value)
	StmtSwitch       // Pure constant-integer multi-way dispatch (Expr = scrutinee, Label = default, SwitchCases)
)

// ExprKind classifies typed HIR expressions.
type ExprKind uint8

const (
	ExprInvalid ExprKind = iota
	ExprConstInt
	ExprConstFloat
	ExprConstBool
	ExprConstString
	ExprConstNil
	ExprLocal
	ExprGlobal
	ExprBinary
	ExprUnary
	ExprCall
	ExprForeignCall
	ExprBuiltin
	ExprIndex
	ExprField            // Struct value or pointer field read (FieldIdx)
	ExprAddr             // Address-of local/global/field/composite
	ExprDeref            // Pointer dereference (*p)
	ExprConvert          // Type conversion
	ExprPrintln          // Builtin print/println
	ExprComposite        // Struct / array composite literal
	ExprNew              // new(T) or Go 1.26 new(expr)
	ExprLen              // Builtin len(x)
	ExprExtCall          // Cross-package function or method call (ExtSym + ParamTypes/ResultTypes)
	ExprMake             // Builtin make([]T, len[, cap]) or make(map[K]V[, hint])
	ExprAppend           // Builtin append(s, elems...)
	ExprCap              // Builtin cap(s)
	ExprSlice            // Subslice/substring s[lo:hi] (Args: [base, lo, hi])
	ExprTuple            // Pack multiple return values into tuple (Args: [e0, e1, ...])
	ExprExtract          // Extract tuple element FieldIdx (Args: [tupleExpr])
	ExprClosure          // Closure value {FuncRef, captured env ptrs in Args}
	ExprCallClosure      // Indirect call of closure/function value (Args: [fnVal, arg0, ...])
	ExprMakeIface        // Box concrete value into interface (Args: [val], ExtSym: concreteSym, IntVal: vtableIdx)
	ExprIfaceCall        // Dynamic interface method call (Args: [iface, arg0, ...], StrVal: methodName, FieldIdx: slot)
	ExprDelete           // Builtin delete(m, k)
	ExprMapIndexOk       // Comma-ok map lookup v, ok := m[k] -> TypeTuple{V, bool}
	ExprChanRecv         // Channel receive: <-ch
	ExprChanRecvOk       // Comma-ok channel receive: v, ok := <-ch -> TypeTuple{T, bool}
	ExprClose            // Builtin close(ch)
	ExprChanTrySend      // Non-blocking try-send for select (Args: [ch, val]) -> bool
	ExprChanTryRecv      // Non-blocking try-recv for select (Args: [ch]) -> TypeTuple{Elem, ok, ready}
	ExprTypeAssert       // Interface type assertion x.(T) or v,ok:=x.(T) (IntVal=typeHash, BoolVal=commaOk)
	ExprStrNextRune      // UTF-8 string range step (Args: [str, pos]) -> TypeTuple{rune, nextPos}
	ExprCopy             // Builtin copy(dst, src) -> int
	ExprClear            // Builtin clear(s or m)
	ExprAppendSpread     // Builtin append(dst, src...)
	ExprUnsafeAdd        // unsafe.Add(ptr, len) -> unsafe.Pointer
	ExprUnsafeSlice      // unsafe.Slice(ptr, len) -> []T
	ExprUnsafeSliceData  // unsafe.SliceData(s) -> *T
	ExprUnsafeString     // unsafe.String(ptr, len) -> string
	ExprUnsafeStringData // unsafe.StringData(s) -> *byte
	ExprPanic            // Builtin panic(v any)
	ExprRecover          // Builtin recover() any
	ExprMapIterInit      // Initialize map iterator (Args: [m]) -> ptr
	ExprMapIterNext      // Advance map iterator (Args: [it]) -> TypeTuple{K, V, ok}
	ExprMin              // Builtin min(a, b, ...)
	ExprMax              // Builtin max(a, b, ...)
	ExprConstComplex     // Constant complex64/complex128 (FloatVal=real, IntVal=math.Float64bits(imag))
	ExprComplex          // Builtin complex(r, i)
	ExprReal             // Builtin real(c)
	ExprImag             // Builtin imag(c)
)

// BinaryOp identifies binary and unary operators.
type BinaryOp uint8

const (
	BinInvalid BinaryOp = iota
	BinAdd
	BinSub
	BinMul
	BinDiv
	BinRem
	BinEq
	BinNeq
	BinLt
	BinLeq
	BinGt
	BinGeq
	BinAnd
	BinOr
	BinXor
	BinShl
	BinShr
	BinLogAnd
	BinLogOr
	BinNot
)

// Expr is a compact, typed HIR expression node.
type Expr struct {
	Kind       ExprKind
	Type       TypeID
	Op         BinaryOp
	IntVal     int64
	FloatVal   float64
	BoolVal    bool
	StrVal     StrID
	LocalIdx   int32
	FieldIdx   int32
	FuncRef    FuncID
	ExtSym     StrID // Qualified symbol for cross-package call or global
	Builtin    directive.BuiltinOp
	Args       []Expr
	FieldInits []int32 // Field indices corresponding to Args for ExprComposite
	Line       uint32
}

// SwitchCase maps a constant integer key to a target label in StmtSwitch.
type SwitchCase struct {
	Val   int64
	Label StrID
}

// Stmt is a compact, typed HIR statement node.
type Stmt struct {
	Kind        StmtKind
	LocalIdx    int32
	Label       StrID // Optional label for StmtLabel / StmtGoto / StmtBreak / StmtContinue / StmtFor / StmtSwitch default
	Target      Expr  // For StmtAssignAddr (e.g. *p = v, s.F = v, global = v)
	Expr        Expr
	Cond        Expr
	Body        []Stmt
	ElseBody    []Stmt
	Post        []Stmt
	SwitchCases []SwitchCase // Only for StmtSwitch
	Line        uint32
}

// ExprHasCallOrBlock reports whether e contains any function/interface/closure
// call or blocking channel operation.
func ExprHasCallOrBlock(e *Expr) bool {
	return !WalkExpr(e, func(x *Expr) bool {
		switch x.Kind {
		case ExprCall, ExprExtCall, ExprForeignCall,
			ExprIfaceCall, ExprCallClosure,
			ExprChanRecv, ExprChanRecvOk:
			return false
		}
		return true
	})
}

func isAtomicSym(sym string) (isAtomic bool, isCAS bool) {
	if sym == "" {
		return false, false
	}
	if len(sym) > 12 && sym[:12] == "sync/atomic." {
		isAtomic = true
	} else if len(sym) > 24 && sym[:24] == "internal/runtime/atomic." {
		isAtomic = true
	} else if len(sym) > 15 && sym[:15] == "__llgo2_atomic_" {
		isAtomic = true
	}
	if !isAtomic {
		return false, false
	}
	// Pure atomic Store ops never read shared state and cannot form a spin-wait loop
	// (e.g. internal/sync.(*HashTrieMap).expand initializing fresh child nodes).
	lastSep := -1
	for i := len(sym) - 1; i >= 0; i-- {
		if sym[i] == '.' || sym[i] == '_' {
			lastSep = i
			break
		}
	}
	base := sym[lastSep+1:]
	if (len(base) >= 5 && (base[:5] == "Store" || base[:5] == "store")) {
		return false, false
	}
	// Distinguish lock-free CAS retry loops from spin-wait loops.
	for i := 0; i+3 <= len(sym); i++ {
		if (sym[i] == 'C' || sym[i] == 'c') &&
			(sym[i+1] == 'A' || sym[i+1] == 'a') &&
			(sym[i+2] == 'S' || sym[i+2] == 's') {
			return true, true
		}
		if i+14 <= len(sym) && sym[i:i+14] == "CompareAndSwap" {
			return true, true
		}
	}
	return true, false
}

func scanAtomicsVisitor(pkg *Package, hasAny, hasCAS *bool) func(*Expr) bool {
	return func(e *Expr) bool {
		var sym string
		switch e.Kind {
		case ExprChanTryRecv, ExprChanTrySend:
			// Non-blocking `select { case <-stop: ... default: ... }` polling inside `for {}`
			// must be cooperatively preemptible so other goroutines can signal `stop` under GOMAXPROCS=1.
			*hasAny = true
		case ExprCall:
			if pkg != nil && int(e.FuncRef) < len(pkg.Funcs) {
				sym = pkg.Str(pkg.Funcs[e.FuncRef].Sym)
			}
		case ExprExtCall, ExprForeignCall:
			if pkg != nil {
				sym = pkg.Str(e.ExtSym)
			}
		}
		if a, c := isAtomicSym(sym); a {
			*hasAny = true
			if c {
				*hasCAS = true
			}
		}
		return true
	}
}

func scanExprAtomics(pkg *Package, e *Expr, hasAny, hasCAS *bool) {
	WalkExpr(e, scanAtomicsVisitor(pkg, hasAny, hasCAS))
}

func scanStmtsAtomics(pkg *Package, stmts []Stmt, hasAny, hasCAS *bool) {
	WalkStmts(stmts, nil, scanAtomicsVisitor(pkg, hasAny, hasCAS))
}

func loopBodyHasEscape(stmts []Stmt, outerLabel StrID, innerLoopDepth int) bool {
	for i := range stmts {
		s := &stmts[i]
		switch s.Kind {
		case StmtReturn, StmtGoto, StmtSwitch:
			return true
		case StmtBreak:
			if innerLoopDepth == 0 || (s.Label != 0 && s.Label == outerLabel) {
				return true
			}
		case StmtFor:
			if loopBodyHasEscape(s.Body, outerLabel, innerLoopDepth+1) {
				return true
			}
		case StmtIf:
			if loopBodyHasEscape(s.Body, outerLabel, innerLoopDepth) ||
				loopBodyHasEscape(s.ElseBody, outerLabel, innerLoopDepth) {
				return true
			}
		case StmtLabel:
			if loopBodyHasEscape(s.Body, outerLabel, innerLoopDepth) {
				return true
			}
		}
	}
	return false
}

// NeedsLoopPreempt reports whether a StmtFor requires a stackless cooperative
// preemption suspend point on its own (independent of any blocking calls inside
// its body). True for:
//  1. Syntactically infinite `for {}` loops with no escaping break/return/goto.
//  2. Loops whose condition performs an atomic synchronization op (e.g. `for !done.Load() {}`
//     or `for !mu.CompareAndSwap(0, 1) {}`).
//  3. Unconditional `for {}` spin-wait loops reading an atomic without a lock-free CAS retry.
//
// Finite pure data-processing loops (e.g. strconv.formatBits, aes.cryptBlocks,
// maps.getWithKey, slices/sort) stay 100% native code with lightweight GC STW
// safepoints instead of infecting their transitive callers into coroutines.
func countLoopStmts(stmts []Stmt, limit int) int {
	n := 0
	for i := range stmts {
		n++
		if n >= limit {
			return n
		}
		s := &stmts[i]
		if len(s.Body) > 0 {
			n += countLoopStmts(s.Body, limit-n)
			if n >= limit {
				return n
			}
		}
		if len(s.ElseBody) > 0 {
			n += countLoopStmts(s.ElseBody, limit-n)
			if n >= limit {
				return n
			}
		}
		if len(s.Post) > 0 {
			n += countLoopStmts(s.Post, limit-n)
			if n >= limit {
				return n
			}
		}
	}
	return n
}

func NeedsLoopPreempt(pkg *Package, st *Stmt) bool {
	if st == nil || st.Kind != StmtFor {
		return false
	}
	var condAtomic, condCAS bool
	scanExprAtomics(pkg, &st.Cond, &condAtomic, &condCAS)
	if condAtomic {
		return true
	}
	if st.Cond.Kind == ExprInvalid {
		if !loopBodyHasEscape(st.Body, st.Label, 0) {
			return true
		}
		// Only treat small unconditional `for {}` loops containing atomic loads
		// as spin-wait loops requiring cooperative preemption; large dispatch/interpreter
		// loops (e.g. switch loops checking a cancellation atomic) keep GC STW safepoints
		// without being forced into stackless coroutines.
		if countLoopStmts(st.Body, 17) <= 16 {
			var bodyAtomic, bodyCAS bool
			scanStmtsAtomics(pkg, st.Body, &bodyAtomic, &bodyCAS)
			if bodyAtomic && !bodyCAS {
				return true
			}
		}
	}
	return false
}

// LocalVar describes a function-local variable or parameter in a lazy HIR body.
type LocalVar struct {
	Name     StrID
	Type     TypeID
	IsParam  bool
	IsResult bool // Named return parameter (re-read after defers / panic recovery)
	Escapes  bool // Captured by a closure or forced heap allocation
	InLoop   bool // Declared inside a loop (gets fresh heap cell per iteration if Escapes)
}

// FuncBody is the lazily decoded HIR body for one function (stored in Section 3).
type FuncBody struct {
	Func   FuncID
	Locals []LocalVar
	Stmts  []Stmt
}

// ExternalDecl records an imported cross-package function/method/global referenced
// by functions in this package (resolved against dependency Unified HIR summaries).
type ExternalDecl struct {
	Sym           StrID
	ParamTypes    []TypeID
	ResultTypes   []TypeID
	IsGlobal      bool
	GlobalType    TypeID
	LinkNamespace directive.LinkNamespace
	BuiltinOp     directive.BuiltinOp
	Flags         SummaryFlags
}

// VTableDesc records a concrete-type-to-interface method dispatch table.
type VTableDesc struct {
	Sym            StrID
	ConcreteSym    StrID
	ConcreteType   TypeID
	TypeHash       uint64
	IfaceType      TypeID
	Methods        []StrID
	AllMethodNames      []StrID
	AllMethodSyms       []StrID
	AllMethodDirectSyms []StrID // Direct receiver method symbols for abi.Method.Tfn (parallel to AllMethodSyms)
}

// Package is the in-memory Unified HIR representation of one compiled package.
type Package struct {
	Path      string
	Name      string
	GoVersion string
	TargetFP  string
	ActionID  string
	Imports   []string
	HasInit   bool

	Strings []string
	strIdx  map[string]StrID
	Files   []StrID          // Deduplicated source/directive filenames (1-based index packed in Line>>20)
	fileIdx map[string]uint32

	Types     []TypeDesc
	Globals   []GlobalDesc
	Externals []ExternalDecl
	VTables   []VTableDesc
	Funcs     []FuncSummary
	Bodies    map[FuncID]*FuncBody // Populated eagerly on Build, or lazily on Reader.DecodeBody(id)
}

// NewPackage initializes an empty Unified HIR package container.
func NewPackage(path, name, goVer, targetFP string) *Package {
	return &Package{
		Path:      path,
		Name:      name,
		GoVersion: goVer,
		TargetFP:  targetFP,
		Strings:   []string{""}, // StrID(0) is always ""
		strIdx:    map[string]StrID{"": 0},
		Types:     []TypeDesc{{Kind: TypeInvalid}}, // TypeID(0) is invalid sentinel
		Bodies:    make(map[FuncID]*FuncBody),
	}
}

// Intern deduplicates s into Package.Strings and returns its StrID.
func (p *Package) Intern(s string) StrID {
	if p.strIdx == nil {
		p.strIdx = make(map[string]StrID, len(p.Strings))
		for i, existing := range p.Strings {
			p.strIdx[existing] = StrID(i)
		}
	}
	if id, ok := p.strIdx[s]; ok {
		return id
	}
	id := StrID(len(p.Strings))
	p.Strings = append(p.Strings, s)
	p.strIdx[s] = id
	return id
}

// CloneForBuild returns a shallow copy of p with isolated Types, Strings, and
// intern maps so concurrent per-package codegen workers can append synthetic
// tuple/coro types or strings without racing on shared hir.Reader.Pkg slices.
func (p *Package) CloneForBuild() *Package {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Types = append([]TypeDesc(nil), p.Types...)
	cp.Strings = append([]string(nil), p.Strings...)
	cp.strIdx = nil
	cp.fileIdx = nil
	return &cp
}

// Str resolves a StrID back to its string.
func (p *Package) Str(id StrID) string {
	if int(id) >= len(p.Strings) {
		return ""
	}
	return p.Strings[id]
}

// InternFile deduplicates a source or //line directive filename into Package.Files
// and returns its 1-based file index (0 = unknown file).
func (p *Package) InternFile(path string) uint32 {
	if path == "" {
		return 0
	}
	if p.fileIdx == nil {
		p.fileIdx = make(map[string]uint32, len(p.Files)+4)
		for i, sid := range p.Files {
			p.fileIdx[p.Str(sid)] = uint32(i + 1)
		}
	}
	if idx, ok := p.fileIdx[path]; ok {
		return idx
	}
	sid := p.Intern(path)
	p.Files = append(p.Files, sid)
	idx := uint32(len(p.Files))
	p.fileIdx[path] = idx
	return idx
}

// MidwayArchStringSym maps Go 1.27 simd Midway bodyless String() methods onto
// the concrete 128-bit simd/archsimd String() implementation (identical ABI).
func MidwayArchStringSym(sym string) string {
	if !strings.HasPrefix(sym, "simd.") || !strings.HasSuffix(sym, ".String") {
		return ""
	}
	recv := sym[len("simd.") : len(sym)-len(".String")]
	switch recv {
	case "Int8s":
		return "simd/archsimd.Int8x16.String"
	case "Int16s":
		return "simd/archsimd.Int16x8.String"
	case "Int32s":
		return "simd/archsimd.Int32x4.String"
	case "Int64s":
		return "simd/archsimd.Int64x2.String"
	case "Uint8s":
		return "simd/archsimd.Uint8x16.String"
	case "Uint16s":
		return "simd/archsimd.Uint16x8.String"
	case "Uint32s":
		return "simd/archsimd.Uint32x4.String"
	case "Uint64s":
		return "simd/archsimd.Uint64x2.String"
	case "Float32s":
		return "simd/archsimd.Float32x4.String"
	case "Float64s":
		return "simd/archsimd.Float64x2.String"
	case "Mask8s":
		return "simd/archsimd.Mask8x16.String"
	case "Mask16s":
		return "simd/archsimd.Mask16x8.String"
	case "Mask32s":
		return "simd/archsimd.Mask32x4.String"
	case "Mask64s":
		return "simd/archsimd.Mask64x2.String"
	}
	return ""
}
