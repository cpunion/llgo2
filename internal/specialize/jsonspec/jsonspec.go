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
			helperName = fmt.Sprintf("__llgo2_spec_json_m_%d", i)
			fmt.Fprintf(&code, "func %s(v %s) ([]byte, error) {\n\tbuf := make([]byte, 0, 64)\n", helperName, te)
			emitJSONEncode(&code, "v", c.valType, 0)
			code.WriteString("\treturn buf, nil\n}\n\n")
		} else {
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

	res.GeneratedSrc = code.String()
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
			fmt.Fprintf(b, "\tbuf = __llgo2_specrt.JSONAppendStr(buf, string(%s))\n", expr)
		case (info & types2.IsUnsigned) != 0:
			fmt.Fprintf(b, "\tbuf = __llgo2_specrt.JSONAppendUint(buf, uint64(%s))\n", expr)
		case (info & types2.IsInteger) != 0:
			fmt.Fprintf(b, "\tbuf = __llgo2_specrt.JSONAppendInt(buf, int64(%s))\n", expr)
		case (info & types2.IsFloat) != 0:
			fmt.Fprintf(b, "\tbuf = __llgo2_specrt.JSONAppendFloat(buf, float64(%s))\n", expr)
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
			fmt.Fprintf(b, "\t{ var bv bool; bv, pos, err = __llgo2_specrt.JSONParseBool(data, pos); if err != nil { return err }; *%s = %s(bv) }\n", ptrExpr, te)
		case (info & types2.IsString) != 0:
			fmt.Fprintf(b, "\t{ var sv string; sv, pos, err = __llgo2_specrt.JSONParseStr(data, pos); if err != nil { return err }; *%s = %s(sv) }\n", ptrExpr, te)
		case (info & types2.IsUnsigned) != 0:
			fmt.Fprintf(b, "\t{ var iv int64; iv, pos, err = __llgo2_specrt.JSONParseInt(data, pos); if err != nil { return err }; *%s = %s(iv) }\n", ptrExpr, te)
		case (info & types2.IsInteger) != 0:
			fmt.Fprintf(b, "\t{ var iv int64; iv, pos, err = __llgo2_specrt.JSONParseInt(data, pos); if err != nil { return err }; *%s = %s(iv) }\n", ptrExpr, te)
		case (info & types2.IsFloat) != 0:
			fmt.Fprintf(b, "\t{ var fv float64; fv, pos, err = __llgo2_specrt.JSONParseFloat(data, pos); if err != nil { return err }; *%s = %s(fv) }\n", ptrExpr, te)
		}
	case *types2.Slice:
		elemTE, _ := spec.TypeExpr(u.Elem(), pkg)
		fmt.Fprintf(b, "\tpos = __llgo2_specrt.JSONSkipWS(data, pos)\n")
		fmt.Fprintf(b, "\tif pos+4 <= len(data) && string(data[pos:pos+4]) == \"null\" { pos += 4; *%s = nil } else {\n", ptrExpr)
		fmt.Fprintf(b, "\t\tif pos >= len(data) || data[pos] != '[' { return __llgo2_specrt.JSONErr(\"expected [\") }\n\t\tpos++\n")
		fmt.Fprintf(b, "\t\tout := make([]%s, 0, 4)\n", elemTE)
		fmt.Fprintf(b, "\t\tfor {\n\t\t\tpos = __llgo2_specrt.JSONSkipWS(data, pos)\n")
		fmt.Fprintf(b, "\t\t\tif pos < len(data) && data[pos] == ']' { pos++; break }\n")
		fmt.Fprintf(b, "\t\t\tvar el %s\n", elemTE)
		emitJSONDecode(b, "(&el)", u.Elem(), pkg, depth+1)
		fmt.Fprintf(b, "\t\t\tout = append(out, el)\n\t\t\tpos = __llgo2_specrt.JSONSkipWS(data, pos)\n")
		fmt.Fprintf(b, "\t\t\tif pos < len(data) && data[pos] == ',' { pos++; continue }\n")
		fmt.Fprintf(b, "\t\t\tif pos < len(data) && data[pos] == ']' { pos++; break }\n")
		fmt.Fprintf(b, "\t\t\treturn __llgo2_specrt.JSONErr(\"expected , or ]\")\n\t\t}\n\t\t*%s = out\n\t}\n", ptrExpr)
	case *types2.Struct:
		fields := structJSONFields(u)
		fmt.Fprintf(b, "\tpos = __llgo2_specrt.JSONSkipWS(data, pos)\n")
		fmt.Fprintf(b, "\tif pos >= len(data) || data[pos] != '{' { return __llgo2_specrt.JSONErr(\"expected {\") }\n\tpos++\n")
		fmt.Fprintf(b, "\tfor {\n\t\tpos = __llgo2_specrt.JSONSkipWS(data, pos)\n")
		fmt.Fprintf(b, "\t\tif pos < len(data) && data[pos] == '}' { pos++; break }\n")
		fmt.Fprintf(b, "\t\tvar key string\n\t\tkey, pos, err = __llgo2_specrt.JSONParseStr(data, pos)\n\t\tif err != nil { return err }\n")
		fmt.Fprintf(b, "\t\tpos = __llgo2_specrt.JSONSkipWS(data, pos)\n")
		fmt.Fprintf(b, "\t\tif pos >= len(data) || data[pos] != ':' { return __llgo2_specrt.JSONErr(\"expected :\") }\n\t\tpos++\n")
		fmt.Fprintf(b, "\t\tswitch key {\n")
		for _, fld := range fields {
			fmt.Fprintf(b, "\t\tcase %q:\n", fld.jsonName)
			emitJSONDecode(b, fmt.Sprintf("(&(%s).%s)", ptrExpr, fld.goName), fld.typ, pkg, depth+1)
		}
		fmt.Fprintf(b, "\t\tdefault:\n\t\t\tpos, err = __llgo2_specrt.JSONSkipVal(data, pos)\n\t\t\tif err != nil { return err }\n\t\t}\n")
		fmt.Fprintf(b, "\t\tpos = __llgo2_specrt.JSONSkipWS(data, pos)\n")
		fmt.Fprintf(b, "\t\tif pos < len(data) && data[pos] == ',' { pos++; continue }\n")
		fmt.Fprintf(b, "\t\tif pos < len(data) && data[pos] == '}' { pos++; break }\n")
		fmt.Fprintf(b, "\t\treturn __llgo2_specrt.JSONErr(\"expected , or }\")\n\t}\n")
	}
}
