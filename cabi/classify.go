package cabi

import (
	"strings"

	"github.com/xgo-dev/llgo2/target"
)

// TypeKind categorizes an ABI-visible value type independently of LLVM or types2.
type TypeKind uint8

const (
	KindVoid   TypeKind = iota
	KindInt             // integer / bool (Size in 1, 2, 4, 8)
	KindFloat           // IEEE-754 float32 (4) or float64 (8)
	KindPtr             // machine pointer
	KindStruct          // aggregate struct with explicit byte offsets
	KindArray           // fixed-length homogeneous array
)

// Field describes one field of a KindStruct Type.
type Field struct {
	Offset int64
	Type   Type
}

// Type is a self-contained, pure-Go layout description passed to C ABI classifiers.
type Type struct {
	Kind   TypeKind
	Size   int64
	Align  int64
	Signed bool
	Elem   *Type   // KindArray element type
	Len    int64   // KindArray element count
	Fields []Field // KindStruct fields
}

// RegKind describes an ABI register class for coerced aggregate chunks.
type RegKind uint8

const (
	RegI8 RegKind = iota
	RegI16
	RegI32
	RegI64
	RegF32
	RegF64
)

func (r RegKind) String() string {
	switch r {
	case RegI8:
		return "i8"
	case RegI16:
		return "i16"
	case RegI32:
		return "i32"
	case RegI64:
		return "i64"
	case RegF32:
		return "f32"
	case RegF64:
		return "f64"
	default:
		return "?"
	}
}

// PassKind describes how a single parameter is passed at the machine ABI boundary.
type PassKind uint8

const (
	PassIgnore   PassKind = iota // Zero-sized type: omitted from ABI signature
	PassDirect                   // Passed directly as its natural scalar/pointer type
	PassCoerce                   // Aggregate coerced to CoerceRegs register chunks
	PassIndirect                 // Caller copies to temp stack slot and passes ptr
	PassByVal                    // Passed on stack with LLVM byval(%T) attribute
)

// RetKind describes how a return value is returned at the machine ABI boundary.
type RetKind uint8

const (
	RetVoid   RetKind = iota // No return value (void or zero-sized)
	RetDirect                // Returned directly in scalar/pointer register
	RetCoerce                // Aggregate coerced to CoerceRegs return registers
	RetSRet                  // Returned via hidden first pointer param (sret)
)

// ParamABI is the classified ABI lowering for one parameter.
type ParamABI struct {
	Kind       PassKind
	CoerceRegs []RegKind
	Align      int64
	Size       int64
}

// ReturnABI is the classified ABI lowering for a function's return value.
type ReturnABI struct {
	Kind       RetKind
	CoerceRegs []RegKind
	Align      int64
	Size       int64
}

// Signature is the complete classified ABI signature for one function.
type Signature struct {
	CallConv CallConv
	UsesCABI bool
	Return   ReturnABI
	Params   []ParamABI
}

// Classifier is implemented by each architecture's C ABI rules.
type Classifier interface {
	ClassifyParam(t Type) ParamABI
	ClassifyReturn(t Type) ReturnABI
}

// ForTarget selects the target-appropriate C ABI Classifier.
func ForTarget(spec *target.Spec) Classifier {
	if spec == nil {
		return AAPCS64{}
	}
	switch spec.CABI {
	case target.CABIAAPCS64:
		return AAPCS64{Darwin: spec.GOOS == "darwin"}
	case target.CABISysV:
		return SysVAMD64{}
	case target.CABIWin64:
		return Win64{Arm64: spec.GOARCH == "arm64"}
	case target.CABIWasmILP32, target.CABIWasmLP64:
		return Wasm32{}
	case target.CABIWin32, target.CABIEmbedded:
		arch := spec.GOARCH
		if strings.HasPrefix(spec.Triple, "riscv32") {
			arch = "riscv32"
		}
		return Embedded32{Arch: arch}
	default:
		if spec.GOARCH == "amd64" {
			if spec.GOOS == "windows" {
				return Win64{}
			}
			return SysVAMD64{}
		}
		if spec.GOARCH == "wasm" {
			return Wasm32{}
		}
		return AAPCS64{Darwin: spec.GOOS == "darwin"}
	}
}

// ClassifySignature classifies a function's parameters and results under spec,
// cc, and policy. Multiple Go results are grouped as a canonical result struct.
func ClassifySignature(spec *target.Spec, cc CallConv, policy LoweringPolicy, params []Type, results []Type) *Signature {
	useCABI := UsesCABI(cc, policy)
	sig := &Signature{
		CallConv: cc,
		UsesCABI: useCABI,
		Params:   make([]ParamABI, len(params)),
	}
	cls := ForTarget(spec)

	if len(results) == 0 {
		sig.Return = ReturnABI{Kind: RetVoid}
	} else {
		retT := results[0]
		if len(results) > 1 {
			retT = packTupleStruct(results)
		}
		if useCABI {
			sig.Return = cls.ClassifyReturn(retT)
		} else {
			sig.Return = ReturnABI{Kind: RetDirect, Size: retT.Size, Align: retT.Align}
		}
	}

	for i, p := range params {
		if useCABI {
			sig.Params[i] = cls.ClassifyParam(p)
		} else if p.Size == 0 {
			sig.Params[i] = ParamABI{Kind: PassIgnore}
		} else {
			sig.Params[i] = ParamABI{Kind: PassDirect, Size: p.Size, Align: p.Align}
		}
	}
	return sig
}

func packTupleStruct(ts []Type) Type {
	var fields []Field
	var off int64
	maxAlign := int64(1)
	for _, t := range ts {
		al := t.Align
		if al < 1 {
			al = 1
		}
		if al > maxAlign {
			maxAlign = al
		}
		off = (off + al - 1) &^ (al - 1)
		fields = append(fields, Field{Offset: off, Type: t})
		off += t.Size
	}
	size := (off + maxAlign - 1) &^ (maxAlign - 1)
	return Type{Kind: KindStruct, Size: size, Align: maxAlign, Fields: fields}
}

// hfaElement inspects t to check whether it is a Homogeneous Floating-Point
// Aggregate (HFA) of 1..maxElems identical float32 or float64 scalars.
func hfaElement(t Type, maxElems int) (RegKind, int, bool) {
	var base RegKind
	haveBase := false
	count := 0
	var walk func(cur Type) bool
	walk = func(cur Type) bool {
		switch cur.Kind {
		case KindFloat:
			rk := RegF64
			if cur.Size == 4 {
				rk = RegF32
			}
			if !haveBase {
				base = rk
				haveBase = true
			} else if base != rk {
				return false
			}
			count++
			return count <= maxElems
		case KindArray:
			if cur.Elem == nil || cur.Len <= 0 {
				return false
			}
			for i := int64(0); i < cur.Len; i++ {
				if !walk(*cur.Elem) {
					return false
				}
			}
			return true
		case KindStruct:
			if len(cur.Fields) == 0 {
				return false
			}
			var expectedOff int64
			for _, f := range cur.Fields {
				if f.Offset != expectedOff {
					return false
				}
				if !walk(f.Type) {
					return false
				}
				expectedOff += f.Type.Size
			}
			return expectedOff == cur.Size
		default:
			return false
		}
	}
	if !walk(t) || !haveBase || count == 0 || count > maxElems {
		return 0, 0, false
	}
	return base, count, true
}

func intChunkReg(sz int64) RegKind {
	switch {
	case sz <= 1:
		return RegI8
	case sz <= 2:
		return RegI16
	case sz <= 4:
		return RegI32
	default:
		return RegI64
	}
}
