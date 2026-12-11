package cgo

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func isUnsupportedBindingFlag(output string) bool {
	return strings.Contains(output, "-binding") ||
		strings.Contains(output, "unknown flag") ||
		strings.Contains(output, "flag provided but not defined")
}

var stdCTypeGoMap = map[string]string{
	"void":      "",
	"char":      "int8",
	"schar":     "int8",
	"uchar":     "uint8",
	"short":     "int16",
	"ushort":    "uint16",
	"int":       "int32",
	"uint":      "uint32",
	"longlong":  "int64",
	"ulonglong": "uint64",
	"float":     "float32",
	"double":    "float64",
	"int8_t":    "int8",
	"uint8_t":   "uint8",
	"int16_t":   "int16",
	"uint16_t":  "uint16",
	"int32_t":   "int32",
	"uint32_t":  "uint32",
	"int64_t":   "int64",
	"uint64_t":  "uint64",
	"uintptr_t": "uintptr",
	"intptr_t":  "int",
	"bool":      "bool",
}

type cProto struct {
	retType string
	params  []string
}

var knownCProtos = map[string]cProto{
	"abs":    {retType: "_Ctype_int", params: []string{"_Ctype_int"}},
	"labs":   {retType: "_Ctype_long", params: []string{"_Ctype_long"}},
	"atoi":   {retType: "_Ctype_int", params: []string{"*_Ctype_char"}},
	"strlen": {retType: "_Ctype_size_t", params: []string{"*_Ctype_char"}},
	"strcmp": {retType: "_Ctype_int", params: []string{"*_Ctype_char", "*_Ctype_char"}},
	"malloc": {retType: "unsafe.Pointer", params: []string{"_Ctype_size_t"}},
	"calloc": {retType: "unsafe.Pointer", params: []string{"_Ctype_size_t", "_Ctype_size_t"}},
	"free":   {retType: "", params: []string{"unsafe.Pointer"}},
	"puts":   {retType: "_Ctype_int", params: []string{"*_Ctype_char"}},
	"exit":   {retType: "", params: []string{"_Ctype_int"}},
	"abort":  {retType: "", params: nil},
}

var cProtoLineRe = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_\s\*]*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*;\s*$`)

// preprocessBindingsFallback implements zero-C-compiler CGo bindings lowering
// when CGO_ENABLED=bindings is active on a host Go toolchain (< Go 1.28) that
// lacks `go tool cgo -binding`. It lowers C.<fn> directly to //go:linkname
// C.<fn> prototypes and never invokes CC/clang.
func preprocessBindingsFallback(req Request, cgoFiles []string, plainGo []frontend.SourceFile, ldflags []string) (*Result, error) {
	cgoSet := make(map[string]bool, len(cgoFiles))
	for _, f := range cgoFiles {
		cgoSet[f] = true
	}

	pkgName := ""
	protos := make(map[string]cProto)
	calledFuncs := make(map[string]bool)
	rewritten := make([]frontend.SourceFile, 0, len(cgoFiles))

	for _, sf := range req.Sources {
		if !cgoSet[sf.Name] {
			continue
		}
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, sf.Name, sf.Src, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("cgobindings parse %s: %w", sf.Name, err)
		}
		if pkgName == "" {
			pkgName = af.Name.Name
		}

		// Extract C prototypes from import "C" preamble comments and strip import "C".
		for _, decl := range af.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.IMPORT {
				continue
			}
			var kept []ast.Spec
			for _, sp := range gd.Specs {
				is, ok := sp.(*ast.ImportSpec)
				if ok && strings.Trim(is.Path.Value, "\"`") == "C" {
					if is.Doc != nil {
						parsePreambleProtos(is.Doc.Text(), protos)
					} else if gd.Doc != nil && len(gd.Specs) == 1 {
						parsePreambleProtos(gd.Doc.Text(), protos)
						gd.Doc = nil
					}
					continue
				}
				kept = append(kept, sp)
			}
			gd.Specs = kept
		}
		// Remove empty import declarations cleanly.
		var keptDecls []ast.Decl
		for _, decl := range af.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.IMPORT && len(gd.Specs) == 0 {
				continue
			}
			keptDecls = append(keptDecls, decl)
		}
		af.Decls = keptDecls

		// Drop comments inside/attached to stripped preamble so formatting won't re-emit raw C lines.
		var keptComments []*ast.CommentGroup
		importEnd := af.Name.End()
		if len(af.Decls) > 0 {
			importEnd = af.Decls[0].Pos()
		}
		for _, cg := range af.Comments {
			text := cg.Text()
			if strings.HasPrefix(strings.TrimSpace(text), "go:build") || strings.HasPrefix(strings.TrimSpace(text), "+build") {
				keptComments = append(keptComments, cg)
				continue
			}
			if cg.Pos() < importEnd && (strings.Contains(text, "#include") || strings.Contains(text, "#cgo") || cProtoLineRe.MatchString(strings.TrimSpace(text))) {
				continue
			}
			keptComments = append(keptComments, cg)
		}
		af.Comments = keptComments

		// Replace C.<ident> selectors with _Ctype_<ident> / _Cfunc_<ident>.
		rewriteCSelectors(af, calledFuncs)

		var buf bytes.Buffer
		if err := format.Node(&buf, fset, af); err != nil {
			return nil, fmt.Errorf("cgobindings format %s: %w", sf.Name, err)
		}
		outName := strings.TrimSuffix(sf.Name, ".go") + ".cgo1.go"
		rewritten = append(rewritten, frontend.SourceFile{Name: outName, Src: buf.String()})
	}

	if pkgName == "" {
		pkgName = filepath.Base(req.PkgDir)
	}
	gotypesSrc := generateBindingsGotypes(pkgName, req.Target, protos, calledFuncs)
	gotypesName := "_cgo_gotypes.go"
	if req.PkgDir != "" {
		gotypesName = filepath.Join(req.PkgDir, "_cgo_gotypes.go")
	}

	res := &Result{
		GoSources:  make([]frontend.SourceFile, 0, len(plainGo)+len(rewritten)+1),
		ExtraFlags: ldflags,
	}
	res.GoSources = append(res.GoSources, plainGo...)
	res.GoSources = append(res.GoSources, frontend.SourceFile{Name: gotypesName, Src: gotypesSrc})
	res.GoSources = append(res.GoSources, rewritten...)
	return res, nil
}

func parsePreambleProtos(preamble string, out map[string]cProto) {
	for _, raw := range strings.Split(preamble, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		m := cProtoLineRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		retRaw, fnName, paramsRaw := strings.TrimSpace(m[1]), strings.TrimSpace(m[2]), strings.TrimSpace(m[3])
		p := cProto{retType: mapCTypeStrToGo(retRaw)}
		if paramsRaw != "" && paramsRaw != "void" {
			for _, part := range strings.Split(paramsRaw, ",") {
				gt := mapCTypeStrToGo(stripParamName(part))
				if gt == "" {
					gt = "unsafe.Pointer"
				}
				p.params = append(p.params, gt)
			}
		}
		out[fnName] = p
	}
}

func stripParamName(decl string) string {
	s := strings.TrimSpace(decl)
	if idx := strings.LastIndex(s, "*"); idx >= 0 {
		return strings.TrimSpace(s[:idx+1])
	}
	fields := strings.Fields(s)
	if len(fields) >= 2 {
		last := fields[len(fields)-1]
		if last != "int" && last != "char" && last != "short" && last != "long" && last != "signed" && last != "unsigned" {
			return strings.Join(fields[:len(fields)-1], " ")
		}
	}
	return s
}

func mapCTypeStrToGo(cType string) string {
	s := strings.TrimSpace(cType)
	s = strings.TrimPrefix(s, "const ")
	s = strings.TrimPrefix(s, "volatile ")
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "*") {
		base := strings.TrimSpace(strings.TrimSuffix(s, "*"))
		if base == "void" || base == "const void" {
			return "unsafe.Pointer"
		}
		return "*" + mapCTypeStrToGo(base)
	}
	norm := strings.Join(strings.Fields(s), " ")
	switch norm {
	case "void":
		return ""
	case "char":
		return "_Ctype_char"
	case "signed char":
		return "_Ctype_schar"
	case "unsigned char":
		return "_Ctype_uchar"
	case "short", "short int":
		return "_Ctype_short"
	case "unsigned short", "unsigned short int":
		return "_Ctype_ushort"
	case "int":
		return "_Ctype_int"
	case "unsigned", "unsigned int":
		return "_Ctype_uint"
	case "long", "long int":
		return "_Ctype_long"
	case "unsigned long", "unsigned long int":
		return "_Ctype_ulong"
	case "long long", "long long int":
		return "_Ctype_longlong"
	case "unsigned long long", "unsigned long long int":
		return "_Ctype_ulonglong"
	case "float":
		return "_Ctype_float"
	case "double":
		return "_Ctype_double"
	case "_Bool", "bool":
		return "_Ctype_bool"
	default:
		if _, ok := stdCTypeGoMap[norm]; ok {
			return "_Ctype_" + norm
		}
		if norm == "size_t" || norm == "ssize_t" {
			return "_Ctype_" + norm
		}
		return "unsafe.Pointer"
	}
}

func isCTypeIdent(name string) bool {
	if _, ok := stdCTypeGoMap[name]; ok {
		return true
	}
	switch name {
	case "long", "ulong", "size_t", "ssize_t":
		return true
	}
	return strings.HasPrefix(name, "struct_") || strings.HasPrefix(name, "union_") || strings.HasPrefix(name, "enum_")
}

func rewriteCSelectors(af *ast.File, calledFuncs map[string]bool) {
	var rewriteExpr func(ast.Node) ast.Node
	rewriteExpr = func(n ast.Node) ast.Node {
		se, ok := n.(*ast.SelectorExpr)
		if !ok {
			return n
		}
		id, ok := se.X.(*ast.Ident)
		if !ok || id.Name != "C" {
			return n
		}
		if isCTypeIdent(se.Sel.Name) {
			return ast.NewIdent("_Ctype_" + se.Sel.Name)
		}
		calledFuncs[se.Sel.Name] = true
		return ast.NewIdent("_Cfunc_" + se.Sel.Name)
	}
	// Replace all SelectorExpr{X: "C"} via AST traversal on parent slices/fields.
	ast.Inspect(af, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if nn, ok := rewriteExpr(x.Fun).(ast.Expr); ok {
				x.Fun = nn
			}
			for i, a := range x.Args {
				if nn, ok := rewriteExpr(a).(ast.Expr); ok {
					x.Args[i] = nn
				}
			}
		case *ast.AssignStmt:
			for i, r := range x.Rhs {
				if nn, ok := rewriteExpr(r).(ast.Expr); ok {
					x.Rhs[i] = nn
				}
			}
		case *ast.ReturnStmt:
			for i, r := range x.Results {
				if nn, ok := rewriteExpr(r).(ast.Expr); ok {
					x.Results[i] = nn
				}
			}
		case *ast.ValueSpec:
			if x.Type != nil {
				if nn, ok := rewriteExpr(x.Type).(ast.Expr); ok {
					x.Type = nn
				}
			}
			for i, v := range x.Values {
				if nn, ok := rewriteExpr(v).(ast.Expr); ok {
					x.Values[i] = nn
				}
			}
		case *ast.StarExpr:
			if nn, ok := rewriteExpr(x.X).(ast.Expr); ok {
				x.X = nn
			}
		case *ast.UnaryExpr:
			if nn, ok := rewriteExpr(x.X).(ast.Expr); ok {
				x.X = nn
			}
		case *ast.BinaryExpr:
			if nn, ok := rewriteExpr(x.X).(ast.Expr); ok {
				x.X = nn
			}
			if nn, ok := rewriteExpr(x.Y).(ast.Expr); ok {
				x.Y = nn
			}
		case *ast.ExprStmt:
			if nn, ok := rewriteExpr(x.X).(ast.Expr); ok {
				x.X = nn
			}
		case *ast.ParenExpr:
			if nn, ok := rewriteExpr(x.X).(ast.Expr); ok {
				x.X = nn
			}
		}
		return true
	})
}

func generateBindingsGotypes(pkgName string, spec *target.Spec, protos map[string]cProto, called map[string]bool) string {
	var b strings.Builder
	b.WriteString("package " + pkgName + "\n\n")
	b.WriteString("import \"unsafe\"\n\n")
	b.WriteString("var _ = unsafe.Pointer(nil)\n\n")

	longGo := "int64"
	ulongGo := "uint64"
	sizeGo := "uint64"
	ssizeGo := "int64"
	if spec != nil && (spec.GOOS == "windows" || spec.PointerSize == 4) {
		longGo = "int32"
		ulongGo = "uint32"
	}
	if spec != nil && spec.PointerSize == 4 {
		sizeGo = "uint32"
		ssizeGo = "int32"
	}

	b.WriteString("type _Ctype_void [0]byte\n")
	b.WriteString("type _Ctype_long = " + longGo + "\n")
	b.WriteString("type _Ctype_ulong = " + ulongGo + "\n")
	b.WriteString("type _Ctype_size_t = " + sizeGo + "\n")
	b.WriteString("type _Ctype_ssize_t = " + ssizeGo + "\n")

	var keys []string
	for k := range stdCTypeGoMap {
		if k != "void" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(fmt.Sprintf("type _Ctype_%s = %s\n", k, stdCTypeGoMap[k]))
	}
	b.WriteString("\n")

	var fnNames []string
	for fn := range called {
		fnNames = append(fnNames, fn)
	}
	sort.Strings(fnNames)
	for _, fn := range fnNames {
		switch fn {
		case "CString":
			b.WriteString("//go:linkname _cgo_b_malloc C.malloc\nfunc _cgo_b_malloc(n _Ctype_size_t) unsafe.Pointer\n")
			b.WriteString("func _Cfunc_CString(s string) *_Ctype_char {\n")
			b.WriteString("\tp := (*byte)(_cgo_b_malloc(_Ctype_size_t(len(s) + 1)))\n")
			b.WriteString("\tslice := unsafe.Slice(p, len(s)+1)\n")
			b.WriteString("\tcopy(slice, s)\n")
			b.WriteString("\tslice[len(s)] = 0\n")
			b.WriteString("\treturn (*_Ctype_char)(unsafe.Pointer(p))\n}\n\n")
			continue
		case "GoString":
			b.WriteString("//go:linkname _cgo_b_strlen C.strlen\nfunc _cgo_b_strlen(p *byte) _Ctype_size_t\n")
			b.WriteString("func _Cfunc_GoString(p *_Ctype_char) string {\n")
			b.WriteString("\tif p == nil { return \"\" }\n")
			b.WriteString("\tn := int(_cgo_b_strlen((*byte)(unsafe.Pointer(p))))\n")
			b.WriteString("\tif n <= 0 { return \"\" }\n")
			b.WriteString("\treturn string(unsafe.Slice((*byte)(unsafe.Pointer(p)), n))\n}\n\n")
			continue
		case "GoStringN":
			b.WriteString("func _Cfunc_GoStringN(p *_Ctype_char, n _Ctype_int) string {\n")
			b.WriteString("\tif p == nil || n <= 0 { return \"\" }\n")
			b.WriteString("\treturn string(unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n)))\n}\n\n")
			continue
		}
		p, ok := protos[fn]
		if !ok {
			p, ok = knownCProtos[fn]
		}
		if !ok {
			p = cProto{retType: "_Ctype_int"}
		}
		var paramDecls []string
		for i, pt := range p.params {
			paramDecls = append(paramDecls, fmt.Sprintf("p%d %s", i, pt))
		}
		retSuffix := ""
		if p.retType != "" {
			retSuffix = " " + p.retType
		}
		b.WriteString(fmt.Sprintf("//go:linkname _Cfunc_%s C.%s\n", fn, fn))
		b.WriteString(fmt.Sprintf("func _Cfunc_%s(%s)%s\n\n", fn, strings.Join(paramDecls, ", "), retSuffix))
	}
	return b.String()
}
