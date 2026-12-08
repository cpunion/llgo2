package driver

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

// classifyFuncDecl populates explicit CallConv and multi-arch cabi.Signature
// metadata on every FuncDecl in a compilation unit.
func classifyFuncDecl(spec *target.Spec, types []hir.TypeDesc, d *backend.FuncDecl) {
	if d == nil {
		return
	}
	switch {
	case d.CallConv == cabi.CallConvStdcall:
		d.CallConv = cabi.CallConvStdcall
	case d.LinkNamespace == directive.LinkStdcall:
		d.CallConv = cabi.CallConvStdcall
	case d.LinkNamespace == directive.LinkC:
		d.CallConv = cabi.CallConvC
	case strings.HasSuffix(d.Sym, "$poll") || strings.HasSuffix(d.Sym, "$spawn"):
		d.CallConv = cabi.CallConvAsync
	case strings.HasSuffix(d.Sym, ".init"):
		d.CallConv = cabi.CallConvInternal
	default:
		d.CallConv = cabi.CallConvGo
	}

	ptrSz := 8
	if spec != nil && spec.PointerSize > 0 {
		ptrSz = int(spec.PointerSize)
	}
	params := make([]cabi.Type, len(d.ParamTypes))
	for i, tid := range d.ParamTypes {
		params[i] = hirTypeToCABI(types, tid, ptrSz, 0)
	}
	results := make([]cabi.Type, len(d.ResultTypes))
	for i, tid := range d.ResultTypes {
		results[i] = hirTypeToCABI(types, tid, ptrSz, 0)
	}
	d.ABI = cabi.ClassifySignature(spec, d.CallConv, cabi.PolicyUnifiedCABI, params, results)
}

func hirTypeToCABI(types []hir.TypeDesc, tid hir.TypeID, ptrSz int, depth int) cabi.Type {
	if depth > 12 || int(tid) >= len(types) {
		return cabi.Type{Kind: cabi.KindPtr, Size: int64(ptrSz), Align: int64(ptrSz)}
	}
	td := types[tid]
	al := td.Align
	if al < 1 {
		al = 1
	}
	switch td.Kind {
	case hir.TypeVoid, hir.TypeInvalid:
		return cabi.Type{Kind: cabi.KindVoid}
	case hir.TypeBool:
		return cabi.Type{Kind: cabi.KindInt, Size: 1, Align: 1}
	case hir.TypeInt8, hir.TypeUint8:
		return cabi.Type{Kind: cabi.KindInt, Size: 1, Align: 1, Signed: td.Kind == hir.TypeInt8}
	case hir.TypeInt16, hir.TypeUint16:
		return cabi.Type{Kind: cabi.KindInt, Size: 2, Align: 2, Signed: td.Kind == hir.TypeInt16}
	case hir.TypeInt32, hir.TypeUint32:
		return cabi.Type{Kind: cabi.KindInt, Size: 4, Align: 4, Signed: td.Kind == hir.TypeInt32}
	case hir.TypeInt64, hir.TypeUint64, hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
		sz := td.Size
		if sz <= 0 {
			sz = int64(ptrSz)
		}
		return cabi.Type{Kind: cabi.KindInt, Size: sz, Align: sz}
	case hir.TypeFloat32:
		return cabi.Type{Kind: cabi.KindFloat, Size: 4, Align: 4}
	case hir.TypeFloat64:
		return cabi.Type{Kind: cabi.KindFloat, Size: 8, Align: 8}
	case hir.TypeComplex64:
		f32 := cabi.Type{Kind: cabi.KindFloat, Size: 4, Align: 4}
		return cabi.Type{Kind: cabi.KindStruct, Size: 8, Align: 4, Fields: []cabi.Field{{Offset: 0, Type: f32}, {Offset: 4, Type: f32}}}
	case hir.TypeComplex128:
		f64 := cabi.Type{Kind: cabi.KindFloat, Size: 8, Align: 8}
		return cabi.Type{Kind: cabi.KindStruct, Size: 16, Align: 8, Fields: []cabi.Field{{Offset: 0, Type: f64}, {Offset: 8, Type: f64}}}
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		return cabi.Type{Kind: cabi.KindPtr, Size: int64(ptrSz), Align: int64(ptrSz)}
	case hir.TypeString:
		p := cabi.Type{Kind: cabi.KindPtr, Size: int64(ptrSz), Align: int64(ptrSz)}
		w := cabi.Type{Kind: cabi.KindInt, Size: int64(ptrSz), Align: int64(ptrSz)}
		return cabi.Type{Kind: cabi.KindStruct, Size: int64(ptrSz * 2), Align: int64(ptrSz), Fields: []cabi.Field{{Offset: 0, Type: p}, {Offset: int64(ptrSz), Type: w}}}
	case hir.TypeInterface:
		p := cabi.Type{Kind: cabi.KindPtr, Size: int64(ptrSz), Align: int64(ptrSz)}
		return cabi.Type{Kind: cabi.KindStruct, Size: int64(ptrSz * 2), Align: int64(ptrSz), Fields: []cabi.Field{{Offset: 0, Type: p}, {Offset: int64(ptrSz), Type: p}}}
	case hir.TypeSlice:
		p := cabi.Type{Kind: cabi.KindPtr, Size: int64(ptrSz), Align: int64(ptrSz)}
		w := cabi.Type{Kind: cabi.KindInt, Size: int64(ptrSz), Align: int64(ptrSz)}
		return cabi.Type{
			Kind: cabi.KindStruct, Size: int64(ptrSz * 3), Align: int64(ptrSz),
			Fields: []cabi.Field{{Offset: 0, Type: p}, {Offset: int64(ptrSz), Type: w}, {Offset: int64(ptrSz * 2), Type: w}},
		}
	case hir.TypeArray:
		el := hirTypeToCABI(types, td.Elem, ptrSz, depth+1)
		return cabi.Type{Kind: cabi.KindArray, Size: td.Size, Align: al, Elem: &el, Len: td.Len}
	case hir.TypeStruct, hir.TypeTuple:
		flds := make([]cabi.Field, len(td.Fields))
		for i, f := range td.Fields {
			flds[i] = cabi.Field{Offset: f.Offset, Type: hirTypeToCABI(types, f.Type, ptrSz, depth+1)}
		}
		return cabi.Type{Kind: cabi.KindStruct, Size: td.Size, Align: al, Fields: flds}
	default:
		return cabi.Type{Kind: cabi.KindPtr, Size: int64(ptrSz), Align: int64(ptrSz)}
	}
}
