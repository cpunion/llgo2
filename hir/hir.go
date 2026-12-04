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
	"github.com/xgo-dev/llgo2/directive"
)

// FormatMagic and FormatVersion identify the .llgounified binary container.
const (
	FormatMagic   = "LL2HIR\x00\x01"
	FormatVersion = uint32(1)
)

// StrID indexes into Package.Strings (deduplicated UTF-8 table).
type StrID uint32

// TypeID indexes into Package.Types.
type TypeID uint32

// FuncID indexes into Package.Funcs.
type FuncID uint32

// SummaryFlags captures interprocedural function facts computed once and
// stored in Section 2 of .llgounified for 100% cache-invariant incremental builds.
type SummaryFlags uint32

const (
	FlagMaySuspend      SummaryFlags = 1 << iota // May suspend (Async coroutine ABI)
	FlagTrySyncEligible                          // Eligible for try_sync zero-frame fast path
	FlagNoInline                                 // //go:noinline
	FlagNoSplit                                  // //go:nosplit
	FlagNoEscape                                 // //go:noescape
	FlagNonBlocking                              // //llgo:nonblocking or compiler leaf allowlist
	FlagLoopPreempt                              // Contains loop requiring strip-mining / backedge preemption
	FlagHasBody                                  // Has Go body in this package
	FlagExportableBody                           // Body stored in Section 3 (inlineable or generic template)
	FlagGeneric                                  // Parameterized generic template
	FlagVariadicC                                // C variadic (__llgo_va_list) calling convention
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
)

// TypeDesc is a canonical target-aware type descriptor in Section 1.
type TypeDesc struct {
	Kind        TypeKind
	Name        StrID
	Size        int64
	Align       int64
	PtrBytes    int64
	HasPointers bool
	CallConv    directive.CallConv
	Elem        TypeID
	Len         int64
}

// FuncSummary is the fixed-stride Section 2 entry for one function/method.
type FuncSummary struct {
	ID              FuncID
	Name            StrID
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
	BodyOffset      uint32 // Byte offset in Section 3 (0 if no lazy body stored)
	BodyLen         uint32 // Byte length in Section 3
}

// StmtKind classifies structured HIR statements stored in lazy bodies.
type StmtKind uint8

const (
	StmtNop StmtKind = iota
	StmtAssign
	StmtReturn
	StmtIf
	StmtFor
	StmtExpr
	StmtDefer
	StmtGo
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
	ExprField
	ExprAddr
	ExprDeref
	ExprConvert
	ExprPrintln
)

// BinaryOp identifies binary arithmetic/comparison/logical operators.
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
)

// Expr is a compact, typed HIR expression node.
type Expr struct {
	Kind     ExprKind
	Type     TypeID
	Op       BinaryOp
	IntVal   int64
	FloatVal float64
	BoolVal  bool
	StrVal   StrID
	LocalIdx int32
	FuncRef  FuncID
	Builtin  directive.BuiltinOp
	Args     []Expr
	Line     uint32
}

// Stmt is a compact, typed HIR statement node.
type Stmt struct {
	Kind     StmtKind
	LocalIdx int32
	Expr     Expr
	Cond     Expr
	Body     []Stmt
	ElseBody []Stmt
	Post     []Stmt
	Line     uint32
}

// LocalVar describes a function-local variable or parameter in a lazy HIR body.
type LocalVar struct {
	Name    StrID
	Type    TypeID
	IsParam bool
}

// FuncBody is the lazily decoded HIR body for one function (stored in Section 3).
type FuncBody struct {
	Func   FuncID
	Locals []LocalVar
	Stmts  []Stmt
}

// Package is the in-memory Unified HIR representation of one compiled package.
type Package struct {
	Path      string
	Name      string
	GoVersion string
	TargetFP  string
	ActionID  string
	PkgKind   directive.PackageKind
	PkgArg    string

	Strings []string
	strIdx  map[string]StrID

	Types  []TypeDesc
	Funcs  []FuncSummary
	Bodies map[FuncID]*FuncBody // Populated eagerly on Build, or lazily on Reader.DecodeBody(id)
}

// NewPackage initializes an empty Unified HIR package container.
func NewPackage(path, name, goVer, targetFP string) *Package {
	p := &Package{
		Path:      path,
		Name:      name,
		GoVersion: goVer,
		TargetFP:  targetFP,
		Strings:   []string{""}, // StrID(0) is always ""
		strIdx:    map[string]StrID{"": 0},
		Types:     []TypeDesc{{Kind: TypeInvalid}}, // TypeID(0) is invalid sentinel
		Bodies:    make(map[FuncID]*FuncBody),
	}
	return p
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

// Str resolves a StrID back to its string.
func (p *Package) Str(id StrID) string {
	if int(id) >= len(p.Strings) {
		return ""
	}
	return p.Strings[id]
}
