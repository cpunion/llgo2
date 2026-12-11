// Package meta holds the side-table metadata attaching LLGo directives,
// calling conventions, link specs, locality, and package kinds to types2
// objects and types without mutating upstream types2 internals.
package meta

import (
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

// FuncMeta records LLGo-specific metadata attached to a package-level function
// or method object.
type FuncMeta struct {
	Link          *directive.LinkSpec
	WasmImport    *directive.WasmImport
	WasmExport    string
	Export        string
	NoInline      bool
	NoSplit       bool
	NoEscape      bool
	UintptrEscape bool
	NoInterface   bool
	NonBlocking   bool
	HasBody       bool
	BuiltinOp     directive.BuiltinOp
	LLVMIntrinsic *directive.LLVMIntrinsicSpec
}

// VarMeta records LLGo-specific metadata attached to a package-level variable.
type VarMeta struct {
	Link          *directive.LinkSpec
	Locality      directive.Locality
	EmbedPatterns []string
	Extern        bool
	CoalesceLink  bool // Go-owned 2-arg //go:linkname variable (zero-init coalesces across packages)
}

// TypeMeta records LLGo-specific metadata attached to a named function type declaration.
type TypeMeta struct {
	CallConv directive.CallConv
}

// FrontMeta is the side-table populated during single-pass parsing and type
// checking. Downstream stages (layout, hir, mir, abi) query FrontMeta rather
// than re-scanning comments or mutating types2.
type FrontMeta struct {
	TypeByName map[string]*TypeMeta // keyed by unqualified package type name (available pre-types2!)
	TypeByObj  map[*types2.TypeName]*TypeMeta
	FuncByObj  map[*types2.Func]*FuncMeta
	VarByObj   map[*types2.Var]*VarMeta
	NodePragma map[syntax.Node]*directive.Pragma
}

// NewFrontMeta constructs an empty side-table.
func NewFrontMeta() *FrontMeta {
	return &FrontMeta{
		TypeByName: make(map[string]*TypeMeta),
		TypeByObj:  make(map[*types2.TypeName]*TypeMeta),
		FuncByObj:  make(map[*types2.Func]*FuncMeta),
		VarByObj:   make(map[*types2.Var]*VarMeta),
		NodePragma: make(map[syntax.Node]*directive.Pragma),
	}
}

// TypeCallConv returns the calling convention attached to t (if t is a Named
// or Alias type backed by a registered TypeName).
func (m *FrontMeta) TypeCallConv(t types2.Type) directive.CallConv {
	if m == nil || t == nil {
		return directive.CallConvGo
	}
	if named, ok := types2.Unalias(t).(*types2.Named); ok {
		obj := named.Obj()
		if obj != nil {
			if tm, ok := m.TypeByObj[obj]; ok {
				return tm.CallConv
			}
			// Fallback by name during early types2 checking before TypeByObj is finalized.
			if tm, ok := m.TypeByName[obj.Name()]; ok {
				return tm.CallConv
			}
		}
	}
	return directive.CallConvGo
}
