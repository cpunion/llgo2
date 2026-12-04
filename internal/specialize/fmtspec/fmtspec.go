// Package fmtspec specializes static fmt.Print/Printf/Println/Sprint/Sprintf/Sprintln
// calls into tiny zero-reflection Go helpers writing directly to fd 1 (stdout)
// or returning formatted strings. When 100% of fmt uses in the entry package
// qualify, the "fmt" import (along with transitive os/reflect/syscall/time/unicode)
// is dropped completely.
package fmtspec

import (
	"fmt"
	"go/constant"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/internal/specialize"
)

// Result holds the source edits and generated helper code for fmt specialization.
type Result struct {
	Edits        []spec.Edit
	GeneratedSrc string
	NeedsUnsafe  bool
	NeedsStdout  bool
}

type fmtCall struct {
	fileName string
	sel      *syntax.SelectorExpr
	fnName   string // Print, Printf, Println, Sprint, Sprintf, Sprintln
	format   string // For Printf/Sprintf: constant format string
	argTypes []types2.Type
}

// Plan inspects cp and returns a specialization Result iff every reference to
// "fmt" in cp can be statically specialized without reflection.
func Plan(cp *frontend.CheckedPackage, idxByFile map[string]*spec.LineIndex) *Result {
	if cp == nil || cp.Info == nil || cp.Pkg == nil {
		return nil
	}
	// Check if "fmt" is imported at all.
	hasFmt := false
	for _, imp := range cp.Pkg.Imports() {
		if imp.Path() == "fmt" {
			hasFmt = true
			break
		}
	}
	if !hasFmt {
		return nil
	}

	// Track all selector references to package "fmt" so any unspecialized use aborts cleanly.
	fmtSels := make(map[*syntax.SelectorExpr]bool)
	var calls []fmtCall
	aborted := false

	for _, f := range cp.Files {
		fname := f.Pos().RelFilename()
		syntax.Inspect(f, func(n syntax.Node) bool {
			if aborted || n == nil {
				return false
			}
			if sel, ok := n.(*syntax.SelectorExpr); ok {
				if obj := cp.Info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "fmt" {
					fmtSels[sel] = true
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
			if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "fmt" {
				return true
			}
			if call.HasDots {
				aborted = true
				return false
			}
			fc, ok := analyzeFmtCall(cp, fname, sel, fn.Name(), call.ArgList)
			if !ok {
				aborted = true
				return false
			}
			calls = append(calls, fc)
			return true
		})
	}
	if aborted || len(calls) == 0 {
		return nil
	}
	// Verify every fmt.X selector was accounted for by an accepted call.
	accepted := make(map[*syntax.SelectorExpr]bool, len(calls))
	for _, c := range calls {
		accepted[c.sel] = true
	}
	for sel := range fmtSels {
		if !accepted[sel] {
			return nil
		}
	}

	res := &Result{}
	var code strings.Builder
	needsBufHelpers := false
	needsFloat := false
	needsComplex := false

	for i, c := range calls {
		li := idxByFile[c.fileName]
		if li == nil {
			return nil
		}
		start, end, ok := li.SelectorSpan(c.sel)
		if !ok {
			return nil
		}
		helperName := fmt.Sprintf("__llgo2_spec_fmt_%d", i)
		res.Edits = append(res.Edits, spec.Edit{
			File:        c.fileName,
			Start:       start,
			End:         end,
			Replacement: helperName,
		})

		isPrint := c.fnName == "Print" || c.fnName == "Printf" || c.fnName == "Println"
		if isPrint {
			res.NeedsStdout = true
			res.NeedsUnsafe = true
		}

		fnCode, usedBuf, usedFlt, usedCplx, ok := emitFmtHelper(helperName, c, cp.Pkg)
		if !ok {
			return nil
		}
		if usedBuf {
			needsBufHelpers = true
		}
		if usedFlt {
			needsFloat = true
		}
		if usedCplx {
			needsComplex = true
		}
		code.WriteString(fnCode)
	}

	var out strings.Builder
	if needsBufHelpers {
		out.WriteString(fmtRuntimeHelpers(needsFloat, needsComplex))
	}
	out.WriteString(code.String())
	res.GeneratedSrc = out.String()
	return res
}

func analyzeFmtCall(cp *frontend.CheckedPackage, fname string, sel *syntax.SelectorExpr, fnName string, args []syntax.Expr) (fmtCall, bool) {
	switch fnName {
	case "Printf", "Sprintf":
		if len(args) < 1 {
			return fmtCall{}, false
		}
		ftv := cp.Info.Types[args[0]]
		if ftv.Value == nil || ftv.Value.Kind() != constant.String {
			return fmtCall{}, false
		}
		format := constant.StringVal(ftv.Value)
		valArgs := args[1:]
		argTypes := make([]types2.Type, len(valArgs))
		for i, a := range valArgs {
			t := cp.Info.Types[a].Type
			if !isSpecializableType(t, cp.Pkg, 0) {
				return fmtCall{}, false
			}
			argTypes[i] = t
		}
		if !validateFormat(format, argTypes) {
			return fmtCall{}, false
		}
		return fmtCall{fileName: fname, sel: sel, fnName: fnName, format: format, argTypes: argTypes}, true

	case "Print", "Println", "Sprint", "Sprintln":
		argTypes := make([]types2.Type, len(args))
		for i, a := range args {
			t := cp.Info.Types[a].Type
			if !isSpecializableType(t, cp.Pkg, 0) {
				return fmtCall{}, false
			}
			argTypes[i] = t
		}
		return fmtCall{fileName: fname, sel: sel, fnName: fnName, argTypes: argTypes}, true
	default:
		return fmtCall{}, false
	}
}

func isSpecializableType(t types2.Type, pkg *types2.Package, depth int) bool {
	if t == nil || depth > 4 {
		return false
	}
	// Bail out if the type implements fmt.Formatter, fmt.Stringer, or error!
	if spec.HasMethod(t, "Format") || spec.HasMethod(t, "String") || spec.HasMethod(t, "Error") {
		return false
	}
	if _, ok := spec.TypeExpr(t, pkg); !ok {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		switch u.Kind() {
		case types2.Bool, types2.Int, types2.Int8, types2.Int16, types2.Int32, types2.Int64,
			types2.Uint, types2.Uint8, types2.Uint16, types2.Uint32, types2.Uint64, types2.Uintptr,
			types2.Float32, types2.Float64, types2.Complex64, types2.Complex128, types2.String,
			types2.UntypedBool, types2.UntypedInt, types2.UntypedRune, types2.UntypedFloat,
			types2.UntypedComplex, types2.UntypedString:
			return true
		}
		return false
	case *types2.Array:
		return isSpecializableType(u.Elem(), pkg, depth+1)
	case *types2.Slice:
		return isSpecializableType(u.Elem(), pkg, depth+1)
	case *types2.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if !isSpecializableType(u.Field(i).Type(), pkg, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

type fmtPart struct {
	literal string
	verb    byte // 0 if literal
	prec    int  // -1 if unset
	argIdx  int
}

func parseFormat(format string) ([]fmtPart, int, bool) {
	var parts []fmtPart
	var lit strings.Builder
	argIdx := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			lit.WriteByte(format[i])
			continue
		}
		if i+1 >= len(format) {
			return nil, 0, false
		}
		if format[i+1] == '%' {
			lit.WriteByte('%')
			i++
			continue
		}
		if lit.Len() > 0 {
			parts = append(parts, fmtPart{literal: lit.String()})
			lit.Reset()
		}
		i++
		prec := -1
		if format[i] == '.' {
			i++
			prec = 0
			if i >= len(format) || format[i] < '0' || format[i] > '9' {
				return nil, 0, false
			}
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				prec = prec*10 + int(format[i]-'0')
				i++
			}
			if i >= len(format) {
				return nil, 0, false
			}
		}
		verb := format[i]
		switch verb {
		case 'd', 'x', 'X', 's', 'q', 't', 'f', 'g', 'v':
			parts = append(parts, fmtPart{verb: verb, prec: prec, argIdx: argIdx})
			argIdx++
		default:
			return nil, 0, false
		}
	}
	if lit.Len() > 0 {
		parts = append(parts, fmtPart{literal: lit.String()})
	}
	return parts, argIdx, true
}

func validateFormat(format string, argTypes []types2.Type) bool {
	parts, nArgs, ok := parseFormat(format)
	if !ok || nArgs != len(argTypes) {
		return false
	}
	for _, p := range parts {
		if p.verb == 0 {
			continue
		}
		t := argTypes[p.argIdx]
		if p.prec >= 0 && p.verb != 'f' {
			return false
		}
		switch p.verb {
		case 'd', 'x', 'X':
			b, ok := t.Underlying().(*types2.Basic)
			if !ok || (b.Info()&types2.IsInteger) == 0 {
				return false
			}
		case 't':
			b, ok := t.Underlying().(*types2.Basic)
			if !ok || (b.Info()&types2.IsBoolean) == 0 {
				return false
			}
		case 's', 'q':
			b, ok := t.Underlying().(*types2.Basic)
			if !ok || (b.Info()&types2.IsString) == 0 {
				return false
			}
		case 'f':
			b, ok := t.Underlying().(*types2.Basic)
			if !ok || (b.Info()&types2.IsFloat) == 0 {
				return false
			}
		case 'g':
			b, ok := t.Underlying().(*types2.Basic)
			if !ok || ((b.Info()&types2.IsFloat) == 0 && (b.Info()&types2.IsComplex) == 0) {
				return false
			}
		case 'v':
			// Any specializable type works with %v.
		}
	}
	return true
}

func emitFmtHelper(name string, c fmtCall, pkg *types2.Package) (string, bool, bool, bool, bool) {
	isPrintf := c.fnName == "Printf" || c.fnName == "Sprintf"
	isPrint := c.fnName == "Print" || c.fnName == "Printf" || c.fnName == "Println"
	isLn := c.fnName == "Println" || c.fnName == "Sprintln"

	var sig strings.Builder
	sig.WriteString("func " + name + "(")
	if isPrintf {
		sig.WriteString("_ string")
		if len(c.argTypes) > 0 {
			sig.WriteString(", ")
		}
	}
	for i, t := range c.argTypes {
		te, ok := spec.TypeExpr(t, pkg)
		if !ok {
			return "", false, false, false, false
		}
		if i > 0 {
			sig.WriteString(", ")
		}
		fmt.Fprintf(&sig, "a%d %s", i, te)
	}
	if isPrint {
		sig.WriteString(") (int, error) {\n")
	} else {
		sig.WriteString(") string {\n")
	}

	// Ultra-compact fast path: literal Printf/Sprintf with 0 value args!
	if isPrintf && len(c.argTypes) == 0 {
		parts, _, ok := parseFormat(c.format)
		if !ok {
			return "", false, false, false, false
		}
		var lit strings.Builder
		for _, p := range parts {
			lit.WriteString(p.literal)
		}
		if isPrint {
			fmt.Fprintf(&sig, "\treturn __llgo2_spec_write_str(%q), nil\n}\n\n", lit.String())
		} else {
			fmt.Fprintf(&sig, "\treturn %q\n}\n\n", lit.String())
		}
		return sig.String(), false, false, false, true
	}

	var body strings.Builder
	body.WriteString("\tvar storage [128]byte\n\tbuf := storage[:0]\n")
	usedFlt := false
	usedCplx := false

	var emitVal func(expr string, t types2.Type, verb byte, prec int, depth int)
	emitVal = func(expr string, t types2.Type, verb byte, prec int, depth int) {
		switch u := t.Underlying().(type) {
		case *types2.Basic:
			info := u.Info()
			switch {
			case (info & types2.IsBoolean) != 0:
				fmt.Fprintf(&body, "\tbuf = __llgo2_fmt_bool(buf, bool(%s))\n", expr)
			case (info & types2.IsString) != 0:
				if verb == 'q' {
					fmt.Fprintf(&body, "\tbuf = __llgo2_fmt_quote(buf, string(%s))\n", expr)
				} else {
					fmt.Fprintf(&body, "\tbuf = append(buf, string(%s)...)\n", expr)
				}
			case (info & types2.IsUnsigned) != 0:
				base := 10
				upper := false
				if verb == 'x' {
					base = 16
				} else if verb == 'X' {
					base = 16
					upper = true
				}
				fmt.Fprintf(&body, "\tbuf = __llgo2_fmt_uint(buf, uint64(%s), %d, %t)\n", expr, base, upper)
			case (info & types2.IsInteger) != 0:
				if verb == 'x' || verb == 'X' {
					fmt.Fprintf(&body, "\tbuf = __llgo2_fmt_int_hex(buf, int64(%s), %t)\n", expr, verb == 'X')
				} else {
					fmt.Fprintf(&body, "\tbuf = __llgo2_fmt_int(buf, int64(%s))\n", expr)
				}
			case (info & types2.IsFloat) != 0:
				usedFlt = true
				if verb == 'f' {
					p := prec
					if p < 0 {
						p = 6
					}
					fmt.Fprintf(&body, "\tbuf = __llgo2_fmt_float_fixed(buf, float64(%s), %d)\n", expr, p)
				} else {
					fmt.Fprintf(&body, "\tbuf = __llgo2_fmt_float_g(buf, float64(%s))\n", expr)
				}
			case (info & types2.IsComplex) != 0:
				usedFlt = true
				usedCplx = true
				fmt.Fprintf(&body, "\tbuf = __llgo2_fmt_complex(buf, float64(real(%s)), float64(imag(%s)))\n", expr, expr)
			}
		case *types2.Array, *types2.Slice:
			var elemT types2.Type
			if arr, ok := u.(*types2.Array); ok {
				elemT = arr.Elem()
			} else {
				elemT = u.(*types2.Slice).Elem()
			}
			idxVar := fmt.Sprintf("i%d", depth)
			fmt.Fprintf(&body, "\tbuf = append(buf, '[')\n")
			fmt.Fprintf(&body, "\tfor %s := 0; %s < len(%s); %s++ {\n", idxVar, idxVar, expr, idxVar)
			fmt.Fprintf(&body, "\t\tif %s > 0 { buf = append(buf, ' ') }\n", idxVar)
			emitVal(fmt.Sprintf("%s[%s]", expr, idxVar), elemT, 'v', -1, depth+1)
			fmt.Fprintf(&body, "\t}\n\tbuf = append(buf, ']')\n")
		case *types2.Struct:
			fmt.Fprintf(&body, "\tbuf = append(buf, '{')\n")
			for fi := 0; fi < u.NumFields(); fi++ {
				if fi > 0 {
					fmt.Fprintf(&body, "\tbuf = append(buf, ' ')\n")
				}
				fld := u.Field(fi)
				emitVal(fmt.Sprintf("%s.%s", expr, fld.Name()), fld.Type(), 'v', -1, depth+1)
			}
			fmt.Fprintf(&body, "\tbuf = append(buf, '}')\n")
		}
	}

	if isPrintf {
		parts, _, _ := parseFormat(c.format)
		for _, p := range parts {
			if p.verb == 0 {
				fmt.Fprintf(&body, "\tbuf = append(buf, %q...)\n", p.literal)
			} else {
				emitVal(fmt.Sprintf("a%d", p.argIdx), c.argTypes[p.argIdx], p.verb, p.prec, 0)
			}
		}
	} else {
		for i, t := range c.argTypes {
			if i > 0 {
				if isLn {
					body.WriteString("\tbuf = append(buf, ' ')\n")
				} else {
					prevStr := isBasicString(c.argTypes[i-1])
					curStr := isBasicString(t)
					if !prevStr && !curStr {
						body.WriteString("\tbuf = append(buf, ' ')\n")
					}
				}
			}
			emitVal(fmt.Sprintf("a%d", i), t, 'v', -1, 0)
		}
		if isLn {
			body.WriteString("\tbuf = append(buf, '\\n')\n")
		}
	}

	if isPrint {
		body.WriteString("\treturn __llgo2_spec_write_bytes(buf), nil\n}\n\n")
	} else {
		body.WriteString("\treturn string(buf)\n}\n\n")
	}
	return sig.String() + body.String(), true, usedFlt, usedCplx, true
}

func isBasicString(t types2.Type) bool {
	b, ok := t.Underlying().(*types2.Basic)
	return ok && (b.Info()&types2.IsString) != 0
}

func fmtRuntimeHelpers(needFloat, needComplex bool) string {
	var b strings.Builder
	b.WriteString(`
func __llgo2_fmt_bool(buf []byte, v bool) []byte {
	if v {
		return append(buf, "true"...)
	}
	return append(buf, "false"...)
}

func __llgo2_fmt_uint(buf []byte, u uint64, base uint64, upper bool) []byte {
	const ldigits = "0123456789abcdef"
	const udigits = "0123456789ABCDEF"
	digits := ldigits
	if upper {
		digits = udigits
	}
	var tmp [24]byte
	i := len(tmp)
	if u == 0 {
		return append(buf, '0')
	}
	for u > 0 {
		i--
		tmp[i] = digits[u%base]
		u /= base
	}
	return append(buf, tmp[i:]...)
}

func __llgo2_fmt_int(buf []byte, v int64) []byte {
	if v < 0 {
		buf = append(buf, '-')
		return __llgo2_fmt_uint(buf, uint64(-v), 10, false)
	}
	return __llgo2_fmt_uint(buf, uint64(v), 10, false)
}

func __llgo2_fmt_int_hex(buf []byte, v int64, upper bool) []byte {
	if v < 0 {
		buf = append(buf, '-')
		return __llgo2_fmt_uint(buf, uint64(-v), 16, upper)
	}
	return __llgo2_fmt_uint(buf, uint64(v), 16, upper)
}

func __llgo2_fmt_quote(buf []byte, s string) []byte {
	buf = append(buf, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf = append(buf, '\\', '"')
		case '\\':
			buf = append(buf, '\\', '\\')
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		default:
			buf = append(buf, c)
		}
	}
	return append(buf, '"')
}
`)
	if needFloat {
		b.WriteString(`
func __llgo2_fmt_float_fixed(buf []byte, f float64, prec int) []byte {
	if f != f {
		return append(buf, "NaN"...)
	}
	if f < 0 {
		buf = append(buf, '-')
		f = -f
	}
	scale := 1.0
	for i := 0; i < prec; i++ {
		scale *= 10.0
	}
	scaled := uint64(f*scale + 0.5)
	div := uint64(scale)
	whole := scaled / div
	frac := scaled % div
	buf = __llgo2_fmt_uint(buf, whole, 10, false)
	if prec > 0 {
		buf = append(buf, '.')
		var tmp [24]byte
		for i := prec - 1; i >= 0; i-- {
			tmp[i] = byte('0' + frac%10)
			frac /= 10
		}
		buf = append(buf, tmp[:prec]...)
	}
	return buf
}

func __llgo2_fmt_float_g(buf []byte, f float64) []byte {
	if f != f {
		return append(buf, "NaN"...)
	}
	if f < 0 {
		buf = append(buf, '-')
		f = -f
	}
	whole := uint64(f)
	if float64(whole) == f && whole < 1000000 {
		return __llgo2_fmt_uint(buf, whole, 10, false)
	}
	// Format up to 6 fractional digits and trim trailing zeros.
	tmp := __llgo2_fmt_float_fixed(nil, f, 6)
	end := len(tmp)
	for end > 0 && tmp[end-1] == '0' {
		end--
	}
	if end > 0 && tmp[end-1] == '.' {
		end--
	}
	return append(buf, tmp[:end]...)
}
`)
	}
	if needComplex {
		b.WriteString(`
func __llgo2_fmt_complex(buf []byte, re, im float64) []byte {
	buf = append(buf, '(')
	buf = __llgo2_fmt_float_g(buf, re)
	if im >= 0 {
		buf = append(buf, '+')
	}
	buf = __llgo2_fmt_float_g(buf, im)
	return append(buf, 'i', ')')
}
`)
	}
	return b.String()
}
