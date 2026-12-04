// Package binaryspec specializes static encoding/binary.Size, Write, and Read
// calls on fixed-size scalars, arrays, and structs into direct little/big-endian
// byte operations with zero reflection.
package binaryspec

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/internal/specialize"
)

// Result holds edits and generated zero-reflect encoding/binary helpers.
type Result struct {
	Edits        []spec.Edit
	GeneratedSrc string
	NeedsIO      bool
	NeedsUnsafe  bool
	ExtraImports map[string]string // alias -> importPath
}

type binCall struct {
	fileName  string
	sel       *syntax.SelectorExpr
	orderSel  *syntax.SelectorExpr
	op        string // "Size", "Write", "Read"
	bigEndian bool
	rwType    types2.Type // concrete or interface type of ArgList[0] for Write/Read
	valType   types2.Type
	isPtr     bool
}

// Plan inspects cp and returns a specialization Result iff every reference to
// "encoding/binary" can be statically specialized without reflection.
func Plan(cp *frontend.CheckedPackage, idxByFile map[string]*spec.LineIndex) *Result {
	if cp == nil || cp.Info == nil || cp.Pkg == nil {
		return nil
	}
	hasBin := false
	for _, imp := range cp.Pkg.Imports() {
		if imp.Path() == "encoding/binary" {
			hasBin = true
			break
		}
	}
	if !hasBin {
		return nil
	}

	binSels := make(map[*syntax.SelectorExpr]bool)
	var calls []binCall
	aborted := false

	for _, f := range cp.Files {
		fname := f.Pos().RelFilename()
		syntax.Inspect(f, func(n syntax.Node) bool {
			if aborted || n == nil {
				return false
			}
			if sel, ok := n.(*syntax.SelectorExpr); ok {
				if obj := cp.Info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "encoding/binary" {
					binSels[sel] = true
				}
			}
			call, ok := n.(*syntax.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*syntax.SelectorExpr)
			if !ok {
				return true
			}
			fn, ok := cp.Info.Uses[sel.Sel].(*types2.Func)
			if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "encoding/binary" {
				return true
			}
			if call.HasDots {
				aborted = true
				return false
			}
			switch fn.Name() {
			case "Size":
				if len(call.ArgList) != 1 {
					aborted = true
					return false
				}
				vt := cp.Info.Types[call.ArgList[0]].Type
				elemT := vt
				isPtr := false
				if p, ok := vt.(*types2.Pointer); ok {
					elemT = p.Elem()
					isPtr = true
				}
				if fixedWireSize(elemT) < 0 {
					aborted = true
					return false
				}
				if _, ok := spec.TypeExpr(vt, cp.Pkg); !ok {
					aborted = true
					return false
				}
				calls = append(calls, binCall{fileName: fname, sel: sel, op: "Size", valType: elemT, isPtr: isPtr})
			case "Write", "Read":
				if len(call.ArgList) != 3 {
					aborted = true
					return false
				}
				ordSel, ok := call.ArgList[1].(*syntax.SelectorExpr)
				if !ok {
					aborted = true
					return false
				}
				ordObj := cp.Info.Uses[ordSel.Sel]
				if ordObj == nil || ordObj.Pkg() == nil || ordObj.Pkg().Path() != "encoding/binary" ||
					(ordObj.Name() != "LittleEndian" && ordObj.Name() != "BigEndian") {
					aborted = true
					return false
				}
				big := ordObj.Name() == "BigEndian"
				vt := cp.Info.Types[call.ArgList[2]].Type
				elemT := vt
				isPtr := false
				if p, ok := vt.(*types2.Pointer); ok {
					elemT = p.Elem()
					isPtr = true
				}
				if fn.Name() == "Read" && !isPtr {
					aborted = true
					return false
				}
				if fixedWireSize(elemT) < 0 {
					aborted = true
					return false
				}
				if _, ok := spec.TypeExpr(vt, cp.Pkg); !ok {
					aborted = true
					return false
				}
				calls = append(calls, binCall{
					fileName: fname, sel: sel, orderSel: ordSel,
					op: fn.Name(), bigEndian: big, rwType: cp.Info.Types[call.ArgList[0]].Type,
					valType: elemT, isPtr: isPtr,
				})
			default:
				aborted = true
				return false
			}
			return true
		})
	}
	if aborted || len(calls) == 0 {
		return nil
	}
	accepted := make(map[*syntax.SelectorExpr]bool, len(calls)*2)
	for _, c := range calls {
		accepted[c.sel] = true
		if c.orderSel != nil {
			accepted[c.orderSel] = true
		}
	}
	for sel := range binSels {
		if !accepted[sel] {
			return nil
		}
	}

	res := &Result{ExtraImports: make(map[string]string)}
	impAliasByPath := make(map[string]string)
	concreteRWType := func(t types2.Type) (string, bool) {
		if t == nil {
			return "", false
		}
		if _, isIface := t.Underlying().(*types2.Interface); isIface {
			return "", false
		}
		ptrPrefix := ""
		base := t
		if p, ok := t.(*types2.Pointer); ok {
			ptrPrefix = "*"
			base = p.Elem()
		}
		named, ok := types2.Unalias(base).(*types2.Named)
		if !ok || named.Obj() == nil || (named.TypeArgs() != nil && named.TypeArgs().Len() > 0) {
			return "", false
		}
		if named.Obj().Pkg() == nil || named.Obj().Pkg() == cp.Pkg {
			return ptrPrefix + named.Obj().Name(), true
		}
		if !named.Obj().Exported() {
			return "", false
		}
		impPath := named.Obj().Pkg().Path()
		alias, ok := impAliasByPath[impPath]
		if !ok {
			alias = fmt.Sprintf("__llgo2_binimp_%d", len(impAliasByPath))
			impAliasByPath[impPath] = alias
			res.ExtraImports[alias] = impPath
		}
		return ptrPrefix + alias + "." + named.Obj().Name(), true
	}
	var code strings.Builder
	for i, c := range calls {
		li := idxByFile[c.fileName]
		if li == nil {
			return nil
		}
		start, end, ok := li.SelectorSpan(c.sel)
		if !ok {
			return nil
		}
		helperName := fmt.Sprintf("__llgo2_spec_bin_%d", i)
		res.Edits = append(res.Edits, spec.Edit{
			File: c.fileName, Start: start, End: end, Replacement: helperName,
		})
		if c.orderSel != nil {
			os, oe, ok := li.SelectorSpan(c.orderSel)
			if !ok {
				return nil
			}
			ordVal := "0"
			if c.bigEndian {
				ordVal = "1"
			}
			res.Edits = append(res.Edits, spec.Edit{
				File: c.fileName, Start: os, End: oe, Replacement: ordVal,
			})
		}

		paramT := c.valType
		if c.isPtr {
			paramT = types2.NewPointer(c.valType)
		}
		paramTE, ok := spec.TypeExpr(paramT, cp.Pkg)
		if !ok {
			return nil
		}
		wireSz := fixedWireSize(c.valType)

		switch c.op {
		case "Size":
			fmt.Fprintf(&code, "func %s(_ %s) int { return %d }\n\n", helperName, paramTE, wireSz)
		case "Write":
			wType := "io.Writer"
			if concrete, ok := concreteRWType(c.rwType); ok {
				wType = concrete
			} else {
				res.NeedsIO = true
			}
			fmt.Fprintf(&code, "func %s(w %s, _ int, v %s) error {\n\tvar buf [%d]byte\n\toff := 0\n", helperName, wType, paramTE, wireSz)
			valExpr := "v"
			if c.isPtr {
				valExpr = "(*v)"
			}
			if emitBinEncode(&code, valExpr, c.valType, c.bigEndian, 0) {
				res.NeedsUnsafe = true
			}
			code.WriteString("\t_ = off\n\t_, err := w.Write(buf[:])\n\treturn err\n}\n\n")
		case "Read":
			if concrete, ok := concreteRWType(c.rwType); ok {
				if concrete == "*bytes.Buffer" && wireSz > 0 {
					res.NeedsIO = true
					fmt.Fprintf(&code, "func %s(r %s, _ int, dst %s) error {\n\tbuf := r.Next(%d)\n\tif len(buf) < %d {\n\t\tif len(buf) == 0 {\n\t\t\treturn io.EOF\n\t\t}\n\t\treturn io.ErrUnexpectedEOF\n\t}\n\t_ = buf[%d]\n\toff := 0\n", helperName, concrete, paramTE, wireSz, wireSz, wireSz-1)
				} else {
					fmt.Fprintf(&code, "func %s(r %s, _ int, dst %s) error {\n\tvar buf [%d]byte\n\tfor n := 0; n < len(buf); {\n\t\tk, err := r.Read(buf[n:])\n\t\tn += k\n\t\tif n >= len(buf) {\n\t\t\tbreak\n\t\t}\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\toff := 0\n", helperName, concrete, paramTE, wireSz)
				}
			} else {
				res.NeedsIO = true
				fmt.Fprintf(&code, "func %s(r io.Reader, _ int, dst %s) error {\n\tvar buf [%d]byte\n\tif _, err := io.ReadFull(r, buf[:]); err != nil {\n\t\treturn err\n\t}\n\toff := 0\n", helperName, paramTE, wireSz)
			}
			if emitBinDecode(&code, "dst", c.valType, c.bigEndian, cp.Pkg, 0) {
				res.NeedsUnsafe = true
			}
			code.WriteString("\t_ = off\n\treturn nil\n}\n\n")
		}
	}
	res.GeneratedSrc = code.String()
	return res
}

func fixedWireSize(t types2.Type) int64 {
	if t == nil {
		return -1
	}
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		switch u.Kind() {
		case types2.Bool, types2.Int8, types2.Uint8:
			return 1
		case types2.Int16, types2.Uint16:
			return 2
		case types2.Int32, types2.Uint32, types2.Float32:
			return 4
		case types2.Int64, types2.Uint64, types2.Float64:
			return 8
		default:
			return -1 // int/uint/uintptr are NOT fixed-size in encoding/binary
		}
	case *types2.Array:
		es := fixedWireSize(u.Elem())
		if es < 0 {
			return -1
		}
		return es * u.Len()
	case *types2.Struct:
		var sum int64
		for i := 0; i < u.NumFields(); i++ {
			fs := fixedWireSize(u.Field(i).Type())
			if fs < 0 {
				return -1
			}
			sum += fs
		}
		return sum
	default:
		return -1
	}
}

func emitBinEncode(b *strings.Builder, expr string, t types2.Type, big bool, depth int) bool {
	needUnsafe := false
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		switch u.Kind() {
		case types2.Bool:
			fmt.Fprintf(b, "\tif %s { buf[off] = 1 } else { buf[off] = 0 }; off++\n", expr)
		case types2.Int8, types2.Uint8:
			fmt.Fprintf(b, "\tbuf[off] = byte(%s); off++\n", expr)
		case types2.Int16, types2.Uint16:
			fmt.Fprintf(b, "\t{ x := uint16(%s); ", expr)
			if big {
				b.WriteString("buf[off] = byte(x >> 8); buf[off+1] = byte(x); off += 2 }\n")
			} else {
				b.WriteString("buf[off] = byte(x); buf[off+1] = byte(x >> 8); off += 2 }\n")
			}
		case types2.Int32, types2.Uint32:
			fmt.Fprintf(b, "\t{ x := uint32(%s); ", expr)
			if big {
				b.WriteString("buf[off] = byte(x >> 24); buf[off+1] = byte(x >> 16); buf[off+2] = byte(x >> 8); buf[off+3] = byte(x); off += 4 }\n")
			} else {
				b.WriteString("buf[off] = byte(x); buf[off+1] = byte(x >> 8); buf[off+2] = byte(x >> 16); buf[off+3] = byte(x >> 24); off += 4 }\n")
			}
		case types2.Float32:
			needUnsafe = true
			fmt.Fprintf(b, "\t{ fv := float32(%s); x := *(*uint32)(unsafe.Pointer(&fv)); ", expr)
			if big {
				b.WriteString("buf[off] = byte(x >> 24); buf[off+1] = byte(x >> 16); buf[off+2] = byte(x >> 8); buf[off+3] = byte(x); off += 4 }\n")
			} else {
				b.WriteString("buf[off] = byte(x); buf[off+1] = byte(x >> 8); buf[off+2] = byte(x >> 16); buf[off+3] = byte(x >> 24); off += 4 }\n")
			}
		case types2.Int64, types2.Uint64:
			fmt.Fprintf(b, "\t{ x := uint64(%s); ", expr)
			if big {
				b.WriteString("buf[off] = byte(x >> 56); buf[off+1] = byte(x >> 48); buf[off+2] = byte(x >> 40); buf[off+3] = byte(x >> 32); buf[off+4] = byte(x >> 24); buf[off+5] = byte(x >> 16); buf[off+6] = byte(x >> 8); buf[off+7] = byte(x); off += 8 }\n")
			} else {
				b.WriteString("buf[off] = byte(x); buf[off+1] = byte(x >> 8); buf[off+2] = byte(x >> 16); buf[off+3] = byte(x >> 24); buf[off+4] = byte(x >> 32); buf[off+5] = byte(x >> 40); buf[off+6] = byte(x >> 48); buf[off+7] = byte(x >> 56); off += 8 }\n")
			}
		case types2.Float64:
			needUnsafe = true
			fmt.Fprintf(b, "\t{ fv := float64(%s); x := *(*uint64)(unsafe.Pointer(&fv)); ", expr)
			if big {
				b.WriteString("buf[off] = byte(x >> 56); buf[off+1] = byte(x >> 48); buf[off+2] = byte(x >> 40); buf[off+3] = byte(x >> 32); buf[off+4] = byte(x >> 24); buf[off+5] = byte(x >> 16); buf[off+6] = byte(x >> 8); buf[off+7] = byte(x); off += 8 }\n")
			} else {
				b.WriteString("buf[off] = byte(x); buf[off+1] = byte(x >> 8); buf[off+2] = byte(x >> 16); buf[off+3] = byte(x >> 24); buf[off+4] = byte(x >> 32); buf[off+5] = byte(x >> 40); buf[off+6] = byte(x >> 48); buf[off+7] = byte(x >> 56); off += 8 }\n")
			}
		}
	case *types2.Array:
		iv := fmt.Sprintf("bi%d", depth)
		fmt.Fprintf(b, "\tfor %s := 0; %s < %d; %s++ {\n", iv, iv, u.Len(), iv)
		if emitBinEncode(b, fmt.Sprintf("%s[%s]", expr, iv), u.Elem(), big, depth+1) {
			needUnsafe = true
		}
		b.WriteString("\t}\n")
	case *types2.Struct:
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			if f.Name() == "_" {
				fmt.Fprintf(b, "\toff += %d\n", fixedWireSize(f.Type()))
				continue
			}
			if emitBinEncode(b, fmt.Sprintf("%s.%s", expr, f.Name()), f.Type(), big, depth+1) {
				needUnsafe = true
			}
		}
	}
	return needUnsafe
}

func emitBinDecode(b *strings.Builder, ptrExpr string, t types2.Type, big bool, pkg *types2.Package, depth int) bool {
	needUnsafe := false
	te, _ := spec.TypeExpr(t, pkg)
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		switch u.Kind() {
		case types2.Bool:
			fmt.Fprintf(b, "\t*%s = %s(buf[off] != 0); off++\n", ptrExpr, te)
		case types2.Int8, types2.Uint8:
			fmt.Fprintf(b, "\t*%s = %s(buf[off]); off++\n", ptrExpr, te)
		case types2.Int16, types2.Uint16:
			if big {
				fmt.Fprintf(b, "\t*%s = %s(uint16(buf[off])<<8 | uint16(buf[off+1])); off += 2\n", ptrExpr, te)
			} else {
				fmt.Fprintf(b, "\t*%s = %s(uint16(buf[off]) | uint16(buf[off+1])<<8); off += 2\n", ptrExpr, te)
			}
		case types2.Int32, types2.Uint32:
			if big {
				fmt.Fprintf(b, "\t*%s = %s(uint32(buf[off])<<24 | uint32(buf[off+1])<<16 | uint32(buf[off+2])<<8 | uint32(buf[off+3])); off += 4\n", ptrExpr, te)
			} else {
				fmt.Fprintf(b, "\t*%s = %s(uint32(buf[off]) | uint32(buf[off+1])<<8 | uint32(buf[off+2])<<16 | uint32(buf[off+3])<<24); off += 4\n", ptrExpr, te)
			}
		case types2.Float32:
			needUnsafe = true
			if big {
				fmt.Fprintf(b, "\t{ x := uint32(buf[off])<<24 | uint32(buf[off+1])<<16 | uint32(buf[off+2])<<8 | uint32(buf[off+3]); *%s = %s(*(*float32)(unsafe.Pointer(&x))); off += 4 }\n", ptrExpr, te)
			} else {
				fmt.Fprintf(b, "\t{ x := uint32(buf[off]) | uint32(buf[off+1])<<8 | uint32(buf[off+2])<<16 | uint32(buf[off+3])<<24; *%s = %s(*(*float32)(unsafe.Pointer(&x))); off += 4 }\n", ptrExpr, te)
			}
		case types2.Int64, types2.Uint64:
			if big {
				fmt.Fprintf(b, "\t*%s = %s(uint64(buf[off])<<56 | uint64(buf[off+1])<<48 | uint64(buf[off+2])<<40 | uint64(buf[off+3])<<32 | uint64(buf[off+4])<<24 | uint64(buf[off+5])<<16 | uint64(buf[off+6])<<8 | uint64(buf[off+7])); off += 8\n", ptrExpr, te)
			} else {
				fmt.Fprintf(b, "\t*%s = %s(uint64(buf[off]) | uint64(buf[off+1])<<8 | uint64(buf[off+2])<<16 | uint64(buf[off+3])<<24 | uint64(buf[off+4])<<32 | uint64(buf[off+5])<<40 | uint64(buf[off+6])<<48 | uint64(buf[off+7])<<56); off += 8\n", ptrExpr, te)
			}
		case types2.Float64:
			needUnsafe = true
			if big {
				fmt.Fprintf(b, "\t{ x := uint64(buf[off])<<56 | uint64(buf[off+1])<<48 | uint64(buf[off+2])<<40 | uint64(buf[off+3])<<32 | uint64(buf[off+4])<<24 | uint64(buf[off+5])<<16 | uint64(buf[off+6])<<8 | uint64(buf[off+7]); *%s = %s(*(*float64)(unsafe.Pointer(&x))); off += 8 }\n", ptrExpr, te)
			} else {
				fmt.Fprintf(b, "\t{ x := uint64(buf[off]) | uint64(buf[off+1])<<8 | uint64(buf[off+2])<<16 | uint64(buf[off+3])<<24 | uint64(buf[off+4])<<32 | uint64(buf[off+5])<<40 | uint64(buf[off+6])<<48 | uint64(buf[off+7])<<56; *%s = %s(*(*float64)(unsafe.Pointer(&x))); off += 8 }\n", ptrExpr, te)
			}
		}
	case *types2.Array:
		iv := fmt.Sprintf("bi%d", depth)
		fmt.Fprintf(b, "\tfor %s := 0; %s < %d; %s++ {\n", iv, iv, u.Len(), iv)
		if emitBinDecode(b, fmt.Sprintf("(&(%s)[%s])", ptrExpr, iv), u.Elem(), big, pkg, depth+1) {
			needUnsafe = true
		}
		b.WriteString("\t}\n")
	case *types2.Struct:
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			if f.Name() == "_" {
				fmt.Fprintf(b, "\toff += %d\n", fixedWireSize(f.Type()))
				continue
			}
			if emitBinDecode(b, fmt.Sprintf("(&(%s).%s)", ptrExpr, f.Name()), f.Type(), big, pkg, depth+1) {
				needUnsafe = true
			}
		}
	}
	return needUnsafe
}
