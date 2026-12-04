// Package jsonspecialize specializes static encoding/json.Marshal and
// encoding/json.Unmarshal calls on fixed-shape structs, slices, and scalars
// into zero-reflection Go encoders/decoders. When 100% of encoding/json uses
// qualify, the "encoding/json" import (and transitive reflect/fmt/os/unicode)
// is eliminated completely.
package jsonspec

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/internal/specialize"
)

// Result holds edits and generated zero-reflect JSON helpers.
type Result struct {
	Edits        []spec.Edit
	GeneratedSrc string
}

type jsonCall struct {
	fileName string
	sel      *syntax.SelectorExpr
	decode   bool
	valType  types2.Type
}

// Plan inspects cp and returns a specialization Result iff every reference to
// "encoding/json" can be statically specialized without reflection.
func Plan(cp *frontend.CheckedPackage, idxByFile map[string]*spec.LineIndex) *Result {
	if cp == nil || cp.Info == nil || cp.Pkg == nil {
		return nil
	}
	hasJSON := false
	for _, imp := range cp.Pkg.Imports() {
		if imp.Path() == "encoding/json" {
			hasJSON = true
			break
		}
	}
	if !hasJSON {
		return nil
	}

	jsonSels := make(map[*syntax.SelectorExpr]bool)
	var calls []jsonCall
	aborted := false

	for _, f := range cp.Files {
		fname := f.Pos().RelFilename()
		syntax.Inspect(f, func(n syntax.Node) bool {
			if aborted || n == nil {
				return false
			}
			if sel, ok := n.(*syntax.SelectorExpr); ok {
				if obj := cp.Info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "encoding/json" {
					jsonSels[sel] = true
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
			if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "encoding/json" {
				return true
			}
			switch fn.Name() {
			case "Marshal":
				if len(call.ArgList) != 1 || call.HasDots {
					aborted = true
					return false
				}
				t := cp.Info.Types[call.ArgList[0]].Type
				if !isJSONType(t, cp.Pkg, 0) {
					aborted = true
					return false
				}
				calls = append(calls, jsonCall{fileName: fname, sel: sel, decode: false, valType: t})
			case "Unmarshal":
				if len(call.ArgList) != 2 || call.HasDots {
					aborted = true
					return false
				}
				pt, ok := cp.Info.Types[call.ArgList[1]].Type.(*types2.Pointer)
				if !ok || !isJSONType(pt.Elem(), cp.Pkg, 0) {
					aborted = true
					return false
				}
				calls = append(calls, jsonCall{fileName: fname, sel: sel, decode: true, valType: pt.Elem()})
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
	accepted := make(map[*syntax.SelectorExpr]bool, len(calls))
	for _, c := range calls {
		accepted[c.sel] = true
	}
	for sel := range jsonSels {
		if !accepted[sel] {
			return nil
		}
	}

	res := &Result{}
	var code strings.Builder
	needEnc := false
	needDec := false

	for i, c := range calls {
		li := idxByFile[c.fileName]
		if li == nil {
			return nil
		}
		start, end, ok := li.SelectorSpan(c.sel)
		if !ok {
			return nil
		}
		te, ok := spec.TypeExpr(c.valType, cp.Pkg)
		if !ok {
			return nil
		}
		var helperName string
		if !c.decode {
			needEnc = true
			helperName = fmt.Sprintf("__llgo2_spec_json_m_%d", i)
			fmt.Fprintf(&code, "func %s(v %s) ([]byte, error) {\n\tbuf := make([]byte, 0, 64)\n", helperName, te)
			emitJSONEncode(&code, "v", c.valType, 0)
			code.WriteString("\treturn buf, nil\n}\n\n")
		} else {
			needDec = true
			helperName = fmt.Sprintf("__llgo2_spec_json_u_%d", i)
			fmt.Fprintf(&code, "func %s(data []byte, dst *%s) error {\n\tpos := 0\n\tvar err error\n", helperName, te)
			emitJSONDecode(&code, "dst", c.valType, cp.Pkg, 0)
			code.WriteString("\t_ = pos\n\treturn err\n}\n\n")
		}
		res.Edits = append(res.Edits, spec.Edit{
			File:        c.fileName,
			Start:       start,
			End:         end,
			Replacement: helperName,
		})
	}

	var out strings.Builder
	if needEnc {
		out.WriteString(jsonEncodeRuntime)
	}
	if needDec {
		out.WriteString(jsonDecodeRuntime)
	}
	out.WriteString(code.String())
	res.GeneratedSrc = out.String()
	return res
}

func isJSONType(t types2.Type, pkg *types2.Package, depth int) bool {
	if t == nil || depth > 5 {
		return false
	}
	// Preserve custom marshaler/unmarshaler semantics via real stdlib fallback.
	for _, m := range []string{"MarshalJSON", "UnmarshalJSON", "MarshalText", "UnmarshalText"} {
		if spec.HasMethod(t, m) {
			return false
		}
	}
	if _, ok := spec.TypeExpr(t, pkg); !ok {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		info := u.Info()
		return (info&(types2.IsBoolean|types2.IsInteger|types2.IsFloat|types2.IsString)) != 0 && (info&types2.IsComplex) == 0
	case *types2.Slice:
		// []byte uses base64 in encoding/json; skip []byte to stay 100% exact.
		if b, ok := u.Elem().Underlying().(*types2.Basic); ok && b.Kind() == types2.Uint8 {
			return false
		}
		return isJSONType(u.Elem(), pkg, depth+1)
	case *types2.Struct:
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			if f.Embedded() {
				return false
			}
			if !f.Exported() {
				continue
			}
			if tag := u.Tag(i); strings.Contains(tag, ",string") {
				return false
			}
			if !isJSONType(f.Type(), pkg, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

type jsonFieldInfo struct {
	goName    string
	jsonName  string
	omitEmpty bool
	typ       types2.Type
}

func structJSONFields(st *types2.Struct) []jsonFieldInfo {
	var out []jsonFieldInfo
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if !f.Exported() {
			continue
		}
		jname := f.Name()
		omit := false
		if tag := extractTag(st.Tag(i), "json"); tag != "" {
			if tag == "-" {
				continue
			}
			parts := strings.Split(tag, ",")
			if parts[0] != "" {
				jname = parts[0]
			}
			for _, opt := range parts[1:] {
				if opt == "omitempty" {
					omit = true
				}
			}
		}
		out = append(out, jsonFieldInfo{goName: f.Name(), jsonName: jname, omitEmpty: omit, typ: f.Type()})
	}
	return out
}

func extractTag(raw, key string) string {
	prefix := key + `:"`
	idx := strings.Index(raw, prefix)
	if idx < 0 {
		return ""
	}
	rest := raw[idx+len(prefix):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func emitJSONEncode(b *strings.Builder, expr string, t types2.Type, depth int) {
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		info := u.Info()
		switch {
		case (info & types2.IsBoolean) != 0:
			fmt.Fprintf(b, "\tif %s { buf = append(buf, \"true\"...) } else { buf = append(buf, \"false\"...) }\n", expr)
		case (info & types2.IsString) != 0:
			fmt.Fprintf(b, "\tbuf = __llgo2_json_append_str(buf, string(%s))\n", expr)
		case (info & types2.IsUnsigned) != 0:
			fmt.Fprintf(b, "\tbuf = __llgo2_json_append_uint(buf, uint64(%s))\n", expr)
		case (info & types2.IsInteger) != 0:
			fmt.Fprintf(b, "\tbuf = __llgo2_json_append_int(buf, int64(%s))\n", expr)
		case (info & types2.IsFloat) != 0:
			fmt.Fprintf(b, "\tbuf = __llgo2_json_append_float(buf, float64(%s))\n", expr)
		}
	case *types2.Slice:
		iv := fmt.Sprintf("ji%d", depth)
		fmt.Fprintf(b, "\tif %s == nil { buf = append(buf, \"null\"...) } else {\n", expr)
		fmt.Fprintf(b, "\t\tbuf = append(buf, '[')\n")
		fmt.Fprintf(b, "\t\tfor %s := 0; %s < len(%s); %s++ {\n", iv, iv, expr, iv)
		fmt.Fprintf(b, "\t\t\tif %s > 0 { buf = append(buf, ',') }\n", iv)
		emitJSONEncode(b, fmt.Sprintf("%s[%s]", expr, iv), u.Elem(), depth+1)
		fmt.Fprintf(b, "\t\t}\n\t\tbuf = append(buf, ']')\n\t}\n")
	case *types2.Struct:
		fields := structJSONFields(u)
		fv := fmt.Sprintf("jf%d", depth)
		fmt.Fprintf(b, "\tbuf = append(buf, '{')\n\t%s := false\n", fv)
		for _, fld := range fields {
			fexpr := fmt.Sprintf("%s.%s", expr, fld.goName)
			if fld.omitEmpty {
				fmt.Fprintf(b, "\tif %s {\n", nonZeroCond(fexpr, fld.typ))
			}
			fmt.Fprintf(b, "\tif %s { buf = append(buf, ',') }\n\t%s = true\n", fv, fv)
			fmt.Fprintf(b, "\tbuf = append(buf, %q...)\n", `"`+fld.jsonName+`":`)
			emitJSONEncode(b, fexpr, fld.typ, depth+1)
			if fld.omitEmpty {
				b.WriteString("\t}\n")
			}
		}
		b.WriteString("\tbuf = append(buf, '}')\n")
	}
}

func nonZeroCond(expr string, t types2.Type) string {
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		if (u.Info() & types2.IsBoolean) != 0 {
			return expr
		}
		if (u.Info() & types2.IsString) != 0 {
			return fmt.Sprintf("len(%s) != 0", expr)
		}
		return fmt.Sprintf("%s != 0", expr)
	case *types2.Slice:
		return fmt.Sprintf("len(%s) != 0", expr)
	default:
		return "true"
	}
}

func emitJSONDecode(b *strings.Builder, ptrExpr string, t types2.Type, pkg *types2.Package, depth int) {
	te, _ := spec.TypeExpr(t, pkg)
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		info := u.Info()
		switch {
		case (info & types2.IsBoolean) != 0:
			fmt.Fprintf(b, "\t{ var bv bool; bv, pos, err = __llgo2_json_parse_bool(data, pos); if err != nil { return err }; *%s = %s(bv) }\n", ptrExpr, te)
		case (info & types2.IsString) != 0:
			fmt.Fprintf(b, "\t{ var sv string; sv, pos, err = __llgo2_json_parse_str(data, pos); if err != nil { return err }; *%s = %s(sv) }\n", ptrExpr, te)
		case (info & types2.IsUnsigned) != 0:
			fmt.Fprintf(b, "\t{ var iv int64; iv, pos, err = __llgo2_json_parse_int(data, pos); if err != nil { return err }; *%s = %s(iv) }\n", ptrExpr, te)
		case (info & types2.IsInteger) != 0:
			fmt.Fprintf(b, "\t{ var iv int64; iv, pos, err = __llgo2_json_parse_int(data, pos); if err != nil { return err }; *%s = %s(iv) }\n", ptrExpr, te)
		case (info & types2.IsFloat) != 0:
			fmt.Fprintf(b, "\t{ var fv float64; fv, pos, err = __llgo2_json_parse_float(data, pos); if err != nil { return err }; *%s = %s(fv) }\n", ptrExpr, te)
		}
	case *types2.Slice:
		elemTE, _ := spec.TypeExpr(u.Elem(), pkg)
		fmt.Fprintf(b, "\tpos = __llgo2_json_skip_ws(data, pos)\n")
		fmt.Fprintf(b, "\tif pos+4 <= len(data) && string(data[pos:pos+4]) == \"null\" { pos += 4; *%s = nil } else {\n", ptrExpr)
		fmt.Fprintf(b, "\t\tif pos >= len(data) || data[pos] != '[' { return __llgo2_json_err(\"expected [\") }\n\t\tpos++\n")
		fmt.Fprintf(b, "\t\tout := make([]%s, 0, 4)\n", elemTE)
		fmt.Fprintf(b, "\t\tfor {\n\t\t\tpos = __llgo2_json_skip_ws(data, pos)\n")
		fmt.Fprintf(b, "\t\t\tif pos < len(data) && data[pos] == ']' { pos++; break }\n")
		fmt.Fprintf(b, "\t\t\tvar el %s\n", elemTE)
		emitJSONDecode(b, "(&el)", u.Elem(), pkg, depth+1)
		fmt.Fprintf(b, "\t\t\tout = append(out, el)\n\t\t\tpos = __llgo2_json_skip_ws(data, pos)\n")
		fmt.Fprintf(b, "\t\t\tif pos < len(data) && data[pos] == ',' { pos++; continue }\n")
		fmt.Fprintf(b, "\t\t\tif pos < len(data) && data[pos] == ']' { pos++; break }\n")
		fmt.Fprintf(b, "\t\t\treturn __llgo2_json_err(\"expected , or ]\")\n\t\t}\n\t\t*%s = out\n\t}\n", ptrExpr)
	case *types2.Struct:
		fields := structJSONFields(u)
		fmt.Fprintf(b, "\tpos = __llgo2_json_skip_ws(data, pos)\n")
		fmt.Fprintf(b, "\tif pos >= len(data) || data[pos] != '{' { return __llgo2_json_err(\"expected {\") }\n\tpos++\n")
		fmt.Fprintf(b, "\tfor {\n\t\tpos = __llgo2_json_skip_ws(data, pos)\n")
		fmt.Fprintf(b, "\t\tif pos < len(data) && data[pos] == '}' { pos++; break }\n")
		fmt.Fprintf(b, "\t\tvar key string\n\t\tkey, pos, err = __llgo2_json_parse_str(data, pos)\n\t\tif err != nil { return err }\n")
		fmt.Fprintf(b, "\t\tpos = __llgo2_json_skip_ws(data, pos)\n")
		fmt.Fprintf(b, "\t\tif pos >= len(data) || data[pos] != ':' { return __llgo2_json_err(\"expected :\") }\n\t\tpos++\n")
		fmt.Fprintf(b, "\t\tswitch key {\n")
		for _, fld := range fields {
			fmt.Fprintf(b, "\t\tcase %q:\n", fld.jsonName)
			emitJSONDecode(b, fmt.Sprintf("(&(%s).%s)", ptrExpr, fld.goName), fld.typ, pkg, depth+1)
		}
		fmt.Fprintf(b, "\t\tdefault:\n\t\t\tpos, err = __llgo2_json_skip_val(data, pos)\n\t\t\tif err != nil { return err }\n\t\t}\n")
		fmt.Fprintf(b, "\t\tpos = __llgo2_json_skip_ws(data, pos)\n")
		fmt.Fprintf(b, "\t\tif pos < len(data) && data[pos] == ',' { pos++; continue }\n")
		fmt.Fprintf(b, "\t\tif pos < len(data) && data[pos] == '}' { pos++; break }\n")
		fmt.Fprintf(b, "\t\treturn __llgo2_json_err(\"expected , or }\")\n\t}\n")
	}
}

const jsonEncodeRuntime = `
func __llgo2_json_append_uint(buf []byte, u uint64) []byte {
	if u == 0 {
		return append(buf, '0')
	}
	var tmp [24]byte
	i := len(tmp)
	for u > 0 {
		i--
		tmp[i] = byte('0' + u%10)
		u /= 10
	}
	return append(buf, tmp[i:]...)
}

func __llgo2_json_append_int(buf []byte, v int64) []byte {
	if v < 0 {
		buf = append(buf, '-')
		return __llgo2_json_append_uint(buf, uint64(-v))
	}
	return __llgo2_json_append_uint(buf, uint64(v))
}

func __llgo2_json_append_float(buf []byte, f float64) []byte {
	if f < 0 {
		buf = append(buf, '-')
		f = -f
	}
	whole := uint64(f)
	if float64(whole) == f && whole < 1000000000 {
		return __llgo2_json_append_uint(buf, whole)
	}
	scaled := uint64(f*1000000.0 + 0.5)
	w := scaled / 1000000
	fr := scaled % 1000000
	buf = __llgo2_json_append_uint(buf, w)
	if fr > 0 {
		buf = append(buf, '.')
		var tmp [6]byte
		for i := 5; i >= 0; i-- {
			tmp[i] = byte('0' + fr%10)
			fr /= 10
		}
		end := 6
		for end > 0 && tmp[end-1] == '0' {
			end--
		}
		buf = append(buf, tmp[:end]...)
	}
	return buf
}

func __llgo2_json_append_str(buf []byte, s string) []byte {
	buf = append(buf, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
			continue
		}
		if start < i {
			buf = append(buf, s[start:i]...)
		}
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
			const hex = "0123456789abcdef"
			buf = append(buf, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		}
		start = i + 1
	}
	if start < len(s) {
		buf = append(buf, s[start:]...)
	}
	return append(buf, '"')
}
`

const jsonDecodeRuntime = `
type __llgo2_json_err string

func (e __llgo2_json_err) Error() string { return string(e) }

func __llgo2_json_skip_ws(data []byte, pos int) int {
	for pos < len(data) {
		c := data[pos]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			pos++
			continue
		}
		break
	}
	return pos
}

func __llgo2_json_parse_str(data []byte, pos int) (string, int, error) {
	pos = __llgo2_json_skip_ws(data, pos)
	if pos >= len(data) || data[pos] != '"' {
		return "", pos, __llgo2_json_err("expected string")
	}
	pos++
	start := pos
	hasEsc := false
	for pos < len(data) {
		c := data[pos]
		if c == '\\' {
			hasEsc = true
			pos += 2
			continue
		}
		if c == '"' {
			if !hasEsc {
				return string(data[start:pos]), pos + 1, nil
			}
			var out []byte
			for i := start; i < pos; i++ {
				if data[i] == '\\' && i+1 < pos {
					i++
					switch data[i] {
					case '"', '\\', '/':
						out = append(out, data[i])
					case 'n':
						out = append(out, '\n')
					case 'r':
						out = append(out, '\r')
					case 't':
						out = append(out, '\t')
					default:
						out = append(out, data[i])
					}
				} else {
					out = append(out, data[i])
				}
			}
			return string(out), pos + 1, nil
		}
		pos++
	}
	return "", pos, __llgo2_json_err("unterminated string")
}

func __llgo2_json_parse_bool(data []byte, pos int) (bool, int, error) {
	pos = __llgo2_json_skip_ws(data, pos)
	if pos+4 <= len(data) && string(data[pos:pos+4]) == "true" {
		return true, pos + 4, nil
	}
	if pos+5 <= len(data) && string(data[pos:pos+5]) == "false" {
		return false, pos + 5, nil
	}
	return false, pos, __llgo2_json_err("expected bool")
}

func __llgo2_json_parse_int(data []byte, pos int) (int64, int, error) {
	pos = __llgo2_json_skip_ws(data, pos)
	if pos >= len(data) {
		return 0, pos, __llgo2_json_err("expected int")
	}
	neg := false
	if data[pos] == '-' {
		neg = true
		pos++
	}
	var n int64
	digits := 0
	for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' {
		n = n*10 + int64(data[pos]-'0')
		pos++
		digits++
	}
	if digits == 0 {
		return 0, pos, __llgo2_json_err("expected int digits")
	}
	if neg {
		n = -n
	}
	return n, pos, nil
}

func __llgo2_json_parse_float(data []byte, pos int) (float64, int, error) {
	pos = __llgo2_json_skip_ws(data, pos)
	if pos >= len(data) {
		return 0, pos, __llgo2_json_err("expected float")
	}
	neg := false
	if data[pos] == '-' {
		neg = true
		pos++
	}
	var val float64
	digits := 0
	for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' {
		val = val*10 + float64(data[pos]-'0')
		pos++
		digits++
	}
	if pos < len(data) && data[pos] == '.' {
		pos++
		mul := 0.1
		for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' {
			val += float64(data[pos]-'0') * mul
			mul *= 0.1
			pos++
			digits++
		}
	}
	if digits == 0 {
		return 0, pos, __llgo2_json_err("expected float digits")
	}
	if neg {
		val = -val
	}
	return val, pos, nil
}

func __llgo2_json_skip_val(data []byte, pos int) (int, error) {
	pos = __llgo2_json_skip_ws(data, pos)
	if pos >= len(data) {
		return pos, __llgo2_json_err("unexpected eof")
	}
	switch data[pos] {
	case '"':
		_, next, err := __llgo2_json_parse_str(data, pos)
		return next, err
	case '{', '[':
		open := data[pos]
		closeB := byte('}')
		if open == '[' {
			closeB = ']'
		}
		depth := 0
		inStr := false
		for pos < len(data) {
			c := data[pos]
			if inStr {
				if c == '\\' {
					pos += 2
					continue
				}
				if c == '"' {
					inStr = false
				}
				pos++
				continue
			}
			if c == '"' {
				inStr = true
			} else if c == open {
				depth++
			} else if c == closeB {
				depth--
				if depth == 0 {
					return pos + 1, nil
				}
			}
			pos++
		}
		return pos, __llgo2_json_err("unterminated container")
	default:
		for pos < len(data) {
			c := data[pos]
			if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				break
			}
			pos++
		}
		return pos, nil
	}
}
`
