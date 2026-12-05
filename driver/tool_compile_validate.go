package driver

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/driver/diag"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

func collectToolCompileDiags(
	cp *frontend.CheckedPackage,
	extra []diag.Diagnostic,
	sources []frontend.SourceFile,
	req ToolCompileRequest,
	goVer string,
) []string {
	var raw []diag.Diagnostic
	if cp != nil && cp.Diags != nil {
		for _, d := range cp.Diags.Items {
			if d.Severity == diag.SeverityError {
				raw = append(raw, d)
			}
		}
	}
	raw = append(raw, extra...)
	if len(raw) == 0 {
		return nil
	}

	// Collect per-file //go:build version hints (e.g. "//go:build go1.21").
	fileBuildVer := make(map[string]string, len(sources))
	for _, sf := range sources {
		if bv := extractFileBuildGoVersion(sf.Src); bv != "" {
			fileBuildVer[sf.Name] = bv
			fileBuildVer[filepath.Base(sf.Name)] = bv
		}
	}

	// Format & enrich messages, and apply Go cmd/compile's same-line deduplication:
	// - At most one "syntax error" per (file, line).
	// - Suppress duplicate identical messages on the same (file, line).
	type lineKey struct {
		file string
		line uint32
	}
	seenSyntaxLine := make(map[lineKey]bool)
	seenMsgLine := make(map[string]bool)
	badImportLine := make(map[lineKey]bool)
	syntaxLabelDefLine := make(map[lineKey]bool)
	for _, d := range extra {
		if strings.HasPrefix(d.Message, "import path ") || strings.HasPrefix(d.Message, "non-canonical import path ") {
			badImportLine[lineKey{file: d.Span.File, line: d.Span.StartLine}] = true
		}
	}
	for _, d := range raw {
		if d.Code == "E0002" && strings.Contains(d.Message, "already defined") {
			syntaxLabelDefLine[lineKey{file: d.Span.File, line: d.Span.StartLine}] = true
		}
	}

	var filtered []diag.Diagnostic
	for _, d := range raw {
		msg := d.Message
		lk := lineKey{file: d.Span.File, line: d.Span.StartLine}
		if badImportLine[lk] && strings.HasPrefix(msg, "could not import ") {
			continue
		}
		if d.Code == "E0100" && syntaxLabelDefLine[lk] && strings.Contains(msg, "already declared") {
			continue
		}
		if strings.Contains(msg, "requires go1.") &&
			!strings.Contains(msg, "-lang was set") &&
			!strings.Contains(msg, "file declares //go:build") {
			bv := fileBuildVer[d.Span.File]
			if bv == "" {
				bv = fileBuildVer[filepath.Base(d.Span.File)]
			}
			if bv != "" {
				msg += fmt.Sprintf(" (file declares //go:build %s)", bv)
			} else if req.LangExplicit && goVer != "" {
				msg += fmt.Sprintf(" (-lang was set to %s; check go.mod)", goVer)
			}
		}
		d.Message = msg

		if strings.HasPrefix(msg, "syntax error") {
			if seenSyntaxLine[lk] {
				continue
			}
			seenSyntaxLine[lk] = true
		} else {
			mk := fmt.Sprintf("%s:%d:%s", d.Span.File, d.Span.StartLine, msg)
			if seenMsgLine[mk] {
				continue
			}
			seenMsgLine[mk] = true
		}
		filtered = append(filtered, d)
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].Span.File != filtered[j].Span.File {
			return filtered[i].Span.File < filtered[j].Span.File
		}
		if filtered[i].Span.StartLine != filtered[j].Span.StartLine {
			return filtered[i].Span.StartLine < filtered[j].Span.StartLine
		}
		return filtered[i].Span.StartCol < filtered[j].Span.StartCol
	})

	maxErrs := 0
	if !req.UnlimitedErrors {
		maxErrs = 10
	}
	out := make([]string, 0, len(filtered)+1)
	for i, d := range filtered {
		if maxErrs > 0 && i >= maxErrs {
			prev := filtered[maxErrs-1]
			out = append(out, formatToolCompileDiag(diag.Diagnostic{
				Severity: diag.SeverityError,
				Span:     prev.Span,
				Message:  "too many errors",
			}))
			break
		}
		out = append(out, formatToolCompileDiag(d))
	}
	return out
}

func extractFileBuildGoVersion(src string) string {
	lines := strings.Split(src, "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "package ") {
			break
		}
		if strings.HasPrefix(line, "//go:build ") {
			expr := strings.TrimSpace(strings.TrimPrefix(line, "//go:build "))
			for _, tok := range strings.Fields(expr) {
				if strings.HasPrefix(tok, "go1.") {
					return tok
				}
			}
		}
	}
	return ""
}

func goMinorVersion(ver string) (int, bool) {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "go")
	parts := strings.Split(v, ".")
	if len(parts) < 2 || parts[0] != "1" {
		return 0, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, false
	}
	return minor, true
}

func spanOfPos(pos syntax.Pos) diag.Span {
	if !pos.IsKnown() {
		return diag.Span{}
	}
	return diag.Span{
		File:      pos.RelFilename(),
		StartLine: uint32(pos.RelLine()),
		StartCol:  uint32(pos.RelCol()),
	}
}

func toolErr(sp diag.Span, format string, args ...interface{}) diag.Diagnostic {
	return diag.Diagnostic{
		Code:     "E0900",
		Severity: diag.SeverityError,
		Span:     sp,
		Message:  fmt.Sprintf(format, args...),
	}
}

func validateToolCompile(
	cp *frontend.CheckedPackage,
	sources []frontend.SourceFile,
	req ToolCompileRequest,
	goVer string,
) []diag.Diagnostic {
	var diags []diag.Diagnostic
	if cp == nil {
		return nil
	}

	// 1. Source-level directive placement & semantics.
	diags = append(diags, validateSourceDirectives(cp, sources, req, goVer)...)

	// 2. AST-level checks that do not require a clean types2 pass (import paths).
	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			imp, ok := decl.(*syntax.ImportDecl)
			if !ok || imp.Path == nil {
				continue
			}
			diags = append(diags, validateImportPath(imp)...)
		}
	}

	if cp.Pkg == nil || cp.Info == nil {
		return diags
	}

	// 3. Function declarations: -complete body check, //go:noescape, //go:uintptrkeepalive.
	diags = append(diags, validateFuncDirectives(cp, req)...)

	// 4. Builtin println/print aggregate checks.
	diags = append(diags, validatePrintBuiltins(cp)...)

	// 5. Recursive anonymous interfaces (bug398, issue16369, issue56103).
	diags = append(diags, validateRecursiveAnonInterfaces(cp)...)

	// 6. //go:nointerface satisfaction checks (issue63333, issue74626).
	diags = append(diags, validateNoInterfaceUses(cp)...)

	// 7. Type size, chan elem, map elem, and stack frame limits (only when typecheck succeeded,
	//    matching Go cmd/compile which stops before backend frame checks on type errors).
	if cp.Diags == nil || !cp.Diags.HasErrors() {
		diags = append(diags, validateTypeAndFrameLimits(cp)...)
	}

	// 8. Incomplete (//go:notinheap) type arguments (typeparam/issue54765).
	diags = append(diags, validateNotInHeapTypeArgs(cp)...)

	return diags
}

func validateImportPath(imp *syntax.ImportDecl) []diag.Diagnostic {
	if imp.Path == nil || imp.Path.Bad {
		return nil
	}
	val, err := strconv.Unquote(imp.Path.Value)
	if err != nil {
		return nil
	}
	sp := spanOfPos(imp.Path.Pos())
	if strings.HasPrefix(val, "/") {
		return []diag.Diagnostic{toolErr(sp, "import path cannot be absolute path")}
	}
	if strings.ContainsRune(val, ':') {
		return []diag.Diagnostic{toolErr(sp, "import path contains invalid character ':'")}
	}
	if val != "" && !strings.HasPrefix(val, "./") && !strings.HasPrefix(val, "../") && val != "." && val != ".." {
		clean := path.Clean(val)
		if clean != val && !strings.Contains(val, "\\") && !strings.ContainsAny(val, " \t\r\n") {
			return []diag.Diagnostic{toolErr(sp, "non-canonical import path %q (should be %q)", val, clean)}
		}
	}
	return nil
}

var funcOnlyDirectives = map[string]bool{
	"go:noinline":          true,
	"go:nosplit":           true,
	"go:noescape":          true,
	"go:norace":            true,
	"go:nowritebarrier":    true,
	"go:nowritebarrierrec": true,
	"go:yeswritebarrierrec": true,
	"go:systemstack":       true,
	"go:uintptrescapes":    true,
	"go:uintptrkeepalive":  true,
	"go:nointerface":       true,
	"go:registerparams":    true,
	"go:wasmimport":        true,
	"go:wasmexport":        true,
}

var runtimeOnlyDirectives = map[string]bool{
	"go:nowritebarrier":    true,
	"go:nowritebarrierrec": true,
	"go:yeswritebarrierrec": true,
	"go:systemstack":       true,
}

func isKnownGoDirective(name string) bool {
	if funcOnlyDirectives[name] {
		return true
	}
	switch name {
	case "go:build", "go:embed", "go:linkname", "go:linknamestd", "go:notinheap",
		"go:cgo_ldflag", "go:cgo_import_static", "go:cgo_import_dynamic",
		"go:cgo_export_static", "go:cgo_export_dynamic", "go:cgo_dynamic_linker":
		return true
	}
	return false
}

func parseDirectiveToken(comment string) (name, args string, ok bool) {
	if !strings.HasPrefix(comment, "//go:") {
		return "", "", false
	}
	body := comment[2:]
	// Strip trailing inline "// ERROR ..." test comments if present on the same line.
	if idx := strings.Index(body, "//"); idx >= 0 {
		body = strings.TrimSpace(body[:idx])
	}
	name = body
	if idx := strings.IndexAny(body, " \t"); idx >= 0 {
		name = body[:idx]
		args = strings.TrimSpace(body[idx+1:])
	}
	if !isKnownGoDirective(name) {
		return "", "", false
	}
	return name, args, true
}

func validateSourceDirectives(
	cp *frontend.CheckedPackage,
	sources []frontend.SourceFile,
	req ToolCompileRequest,
	goVer string,
) []diag.Diagnostic {
	var diags []diag.Diagnostic
	seenLinknames := make(map[string]bool)
	minorVer, hasMinor := goMinorVersion(goVer)
	isRuntime := req.Std || req.PkgPath == "runtime" || strings.HasPrefix(req.PkgPath, "runtime/") || strings.HasPrefix(req.PkgPath, "internal/runtime/")

	for fi, sf := range sources {
		var synFile *syntax.File
		if fi < len(cp.Files) {
			synFile = cp.Files[fi]
		}
		importsEmbed := false
		funcDeclLines := make(map[uint32]bool)
		pkgLine := uint32(0)
		type funcRange struct{ start, end uint32 }
		var funcRanges []funcRange
		if synFile != nil {
			pkgLine = uint32(synFile.Pos().Line())
			for _, d := range synFile.DeclList {
				switch dd := d.(type) {
				case *syntax.ImportDecl:
					if dd.Path != nil {
						if u, err := strconv.Unquote(dd.Path.Value); err == nil && u == "embed" {
							importsEmbed = true
						}
					}
				case *syntax.FuncDecl:
					funcDeclLines[uint32(dd.Pos().Line())] = true
					if dd.Body != nil {
						s := uint32(dd.Body.Pos().Line())
						e := uint32(dd.Body.Rbrace.Line())
						if e >= s {
							funcRanges = append(funcRanges, funcRange{start: s, end: e})
						}
					}
				}
			}
		}

		inFuncBody := func(physLine uint32) bool {
			for _, r := range funcRanges {
				if physLine > r.start && physLine < r.end {
					return true
				}
			}
			return false
		}

		lines := strings.Split(sf.Src, "\n")
		// Precompute which physical lines have non-comment code tokens (handling raw strings & block comments).
		codeLine := make([]bool, len(lines)+1)
		lineDirective := make([]struct {
			name     string
			args     string
			trailing bool
			virtFile string
			virtLine uint32
		}, len(lines)+1)

		curFile := sf.Name
		curLine := uint32(0)
		inBlockComment := false
		inRawStr := false

		for idx, raw := range lines {
			phys := uint32(idx + 1)
			curLine++
			// Scan raw line for //line directive, //go: directive, and code tokens.
			inStr := false
			inRune := false
			hasCode := false
			commentStart := -1
			for i := 0; i < len(raw); i++ {
				ch := raw[i]
				if inBlockComment {
					if ch == '*' && i+1 < len(raw) && raw[i+1] == '/' {
						inBlockComment = false
						i++
					}
					continue
				}
				if inRawStr {
					hasCode = true
					if ch == '`' {
						inRawStr = false
					}
					continue
				}
				if inStr {
					hasCode = true
					if ch == '\\' && i+1 < len(raw) {
						i++
						continue
					}
					if ch == '"' {
						inStr = false
					}
					continue
				}
				if inRune {
					hasCode = true
					if ch == '\\' && i+1 < len(raw) {
						i++
						continue
					}
					if ch == '\'' {
						inRune = false
					}
					continue
				}
				if ch == '/' && i+1 < len(raw) && raw[i+1] == '*' {
					inBlockComment = true
					i++
					continue
				}
				if ch == '/' && i+1 < len(raw) && raw[i+1] == '/' {
					commentStart = i
					break
				}
				if ch == '`' {
					inRawStr = true
					hasCode = true
					continue
				}
				if ch == '"' {
					inStr = true
					hasCode = true
					continue
				}
				if ch == '\'' {
					inRune = true
					hasCode = true
					continue
				}
				if ch != ' ' && ch != '\t' && ch != '\r' {
					hasCode = true
				}
			}
			codeLine[phys] = hasCode

			if commentStart >= 0 {
				cmt := strings.TrimRight(raw[commentStart:], "\r")
				if !hasCode && strings.HasPrefix(cmt, "//line ") {
					spec := strings.TrimSpace(strings.TrimPrefix(cmt, "//line "))
					if colon := strings.LastIndexByte(spec, ':'); colon > 0 {
						if ln, err := strconv.Atoi(spec[colon+1:]); err == nil && ln > 0 {
							fspec := spec[:colon]
							if fspec != "" {
								curFile = fspec
							}
							curLine = uint32(ln - 1)
						}
					}
					continue
				}
				if name, args, ok := parseDirectiveToken(cmt); ok {
					lineDirective[phys].name = name
					lineDirective[phys].args = args
					lineDirective[phys].trailing = hasCode
					lineDirective[phys].virtFile = curFile
					lineDirective[phys].virtLine = curLine
				}
			}
		}

		// Helper: find the next physical line after phys that has actual code.
		nextCodeLine := func(phys uint32) uint32 {
			for p := phys + 1; int(p) < len(codeLine); p++ {
				if codeLine[p] {
					return p
				}
			}
			return 0
		}

		// Track which top-level func decl lines have //go:nosplit or //go:uintptrkeepalive.
		funcHasNoSplit := make(map[uint32]bool)
		var uintptrKeepAliveAt []struct {
			funcLine uint32
			sp       diag.Span
		}
		for phys := uint32(1); int(phys) < len(lineDirective); phys++ {
			ld := lineDirective[phys]
			if ld.name == "go:nosplit" && !ld.trailing && !inFuncBody(phys) {
				if nc := nextCodeLine(phys); nc != 0 && funcDeclLines[nc] {
					funcHasNoSplit[nc] = true
				}
			}
		}

		for phys := uint32(1); int(phys) < len(lineDirective); phys++ {
			ld := lineDirective[phys]
			if ld.name == "" {
				continue
			}
			sp := diag.Span{File: ld.virtFile, StartLine: ld.virtLine, StartCol: 1}
			switch ld.name {
			case "go:build":
				if ld.trailing || (pkgLine > 0 && phys > pkgLine) {
					diags = append(diags, toolErr(sp, "misplaced compiler directive"))
				}
			case "go:cgo_ldflag":
				if strings.TrimSpace(ld.args) == "" {
					diags = append(diags, toolErr(sp, "usage: //go:cgo_ldflag arg"))
				}
			case "go:embed":
				if hasMinor && minorVer < 16 {
					diags = append(diags, toolErr(sp, "go:embed requires go1.16 or later (-lang was set to %s; check go.mod)", goVer))
					continue
				}
				if !importsEmbed {
					diags = append(diags, toolErr(sp, "go:embed only allowed in Go files that import \"embed\""))
					continue
				}
				if inFuncBody(phys) {
					diags = append(diags, toolErr(sp, "go:embed cannot apply to var inside func"))
				}
			case "go:linkname", "go:linknamestd":
				if cp.Pkg == nil || (hasMinor && minorVer < 18) {
					continue
				}
				fields := strings.Fields(ld.args)
				if len(fields) == 0 {
					continue
				}
				localName := fields[0]
				targetName := ""
				if len(fields) >= 2 {
					targetName = fields[1]
				}
				if strings.Contains(targetName, "[") && strings.Contains(targetName, "]") {
					diags = append(diags, toolErr(sp, "//go:linkname reference of an instantiation is not allowed"))
					continue
				}
				obj := cp.Pkg.Scope().Lookup(localName)
				isFuncOrVar := false
				if obj != nil {
					switch obj.(type) {
					case *types2.Func, *types2.Var:
						isFuncOrVar = true
					}
				}
				if !isFuncOrVar {
					diags = append(diags, toolErr(sp, "//go:linkname must refer to declared function or variable"))
					continue
				}
				if seenLinknames[localName] {
					diags = append(diags, toolErr(sp, "duplicate //go:linkname for %s", localName))
					continue
				}
				seenLinknames[localName] = true
			default:
				if runtimeOnlyDirectives[ld.name] && !isRuntime {
					diags = append(diags, toolErr(sp, "//%s only allowed in runtime", ld.name))
					continue
				}
				if funcOnlyDirectives[ld.name] {
					if ld.trailing || inFuncBody(phys) {
						diags = append(diags, toolErr(sp, "misplaced compiler directive"))
						continue
					}
					nc := nextCodeLine(phys)
					if nc == 0 || !funcDeclLines[nc] {
						diags = append(diags, toolErr(sp, "misplaced compiler directive"))
						continue
					}
					if ld.name == "go:uintptrkeepalive" {
						uintptrKeepAliveAt = append(uintptrKeepAliveAt, struct {
							funcLine uint32
							sp       diag.Span
						}{funcLine: nc, sp: diag.Span{File: ld.virtFile, StartLine: ld.virtLine + (nc - phys), StartCol: 1}})
					}
				}
			}
		}
		for _, uk := range uintptrKeepAliveAt {
			if !funcHasNoSplit[uk.funcLine] {
				diags = append(diags, toolErr(uk.sp, "go:uintptrkeepalive requires go:nosplit"))
			}
		}
	}
	return diags
}

func validateFuncDirectives(cp *frontend.CheckedPackage, req ToolCompileRequest) []diag.Diagnostic {
	var diags []diag.Diagnostic
	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			fd, ok := decl.(*syntax.FuncDecl)
			if !ok {
				continue
			}
			var fnObj *types2.Func
			if fd.Name != nil {
				fnObj, _ = cp.Info.Defs[fd.Name].(*types2.Func)
			}
			fm := cp.Meta.FuncByObj[fnObj]
			hasNoEscape := fm != nil && fm.NoEscape
			hasLink := fm != nil && (fm.Link != nil || fm.WasmImport != nil)
			if hasNoEscape && fd.Body != nil {
				diags = append(diags, toolErr(spanOfPos(fd.Pos()), "can only use //go:noescape with external func implementations"))
			}
			if req.Complete && fd.Body == nil && !hasLink {
				diags = append(diags, toolErr(spanOfPos(fd.Pos()), "missing function body"))
			}
		}
	}
	return diags
}

func validatePrintBuiltins(cp *frontend.CheckedPackage) []diag.Diagnostic {
	var diags []diag.Diagnostic
	for _, f := range cp.Files {
		syntax.Inspect(f, func(n syntax.Node) bool {
			ce, ok := n.(*syntax.CallExpr)
			if !ok {
				return true
			}
			nm, ok := ce.Fun.(*syntax.Name)
			if !ok || (nm.Value != "print" && nm.Value != "println") {
				return true
			}
			if _, isBuiltin := cp.Info.Uses[nm].(*types2.Builtin); !isBuiltin {
				return true
			}
			for _, arg := range ce.ArgList {
				tv, ok := cp.Info.Types[arg]
				if !ok || tv.Type == nil {
					continue
				}
				switch tv.Type.Underlying().(type) {
				case *types2.Array, *types2.Struct:
					diags = append(diags, toolErr(spanOfPos(ce.Pos()), "illegal types for operand: %s", nm.Value))
				}
			}
			return true
		})
	}
	return diags
}

func validateRecursiveAnonInterfaces(cp *frontend.CheckedPackage) []diag.Diagnostic {
	var diags []diag.Diagnostic
	reportedNamed := make(map[*types2.Named]bool)
	for _, f := range cp.Files {
		syntax.Inspect(f, func(n syntax.Node) bool {
			switch x := n.(type) {
			case *syntax.TypeDecl:
				if x.Name == nil || x.Alias {
					return true
				}
				tn, ok := cp.Info.Defs[x.Name].(*types2.TypeName)
				if !ok || tn == nil {
					return true
				}
				named, ok := tn.Type().(*types2.Named)
				if !ok || reportedNamed[named] {
					return true
				}
				iface, ok := named.Underlying().(*types2.Interface)
				if !ok {
					return true
				}
				if peers := recursiveAnonInterfacePeers(named, iface); len(peers) > 0 {
					for p := range peers {
						reportedNamed[p] = true
					}
					reportedNamed[named] = true
					diags = append(diags, toolErr(spanOfPos(x.Pos()), "invalid recursive type: anonymous interface refers to itself"))
				}
			case *syntax.VarDecl:
				if x.Type == nil {
					return true
				}
				tv, ok := cp.Info.Types[x.Type]
				if !ok || tv.Type == nil {
					return true
				}
				if iface, ok := tv.Type.(*types2.Interface); ok {
					if anonIfaceRefersToSelf(iface, iface, make(map[types2.Type]bool)) {
						diags = append(diags, toolErr(spanOfPos(x.Pos()), "invalid recursive type: anonymous interface refers to itself"))
					}
				}
			}
			return true
		})
	}
	return diags
}

func recursiveAnonInterfacePeers(root *types2.Named, iface *types2.Interface) map[*types2.Named]bool {
	visited := make(map[types2.Type]bool)
	peers := make(map[*types2.Named]bool)
	var checkIface func(it *types2.Interface, insideAnon bool) bool
	var checkType func(t types2.Type, insideAnon bool) bool

	checkType = func(t types2.Type, insideAnon bool) bool {
		if t == nil {
			return false
		}
		t = types2.Unalias(t)
		if t == root {
			return insideAnon
		}
		switch u := t.(type) {
		case *types2.Interface:
			return checkIface(u, true)
		case *types2.Pointer:
			return checkType(u.Elem(), insideAnon)
		case *types2.Slice:
			return checkType(u.Elem(), insideAnon)
		case *types2.Array:
			return checkType(u.Elem(), insideAnon)
		case *types2.Chan:
			return checkType(u.Elem(), insideAnon)
		case *types2.Map:
			return checkType(u.Key(), insideAnon) || checkType(u.Elem(), insideAnon)
		case *types2.Struct:
			for i := 0; i < u.NumFields(); i++ {
				if checkType(u.Field(i).Type(), insideAnon) {
					return true
				}
			}
		case *types2.Signature:
			for i := 0; i < u.Params().Len(); i++ {
				if checkType(u.Params().At(i).Type(), insideAnon) {
					return true
				}
			}
			for i := 0; i < u.Results().Len(); i++ {
				if checkType(u.Results().At(i).Type(), insideAnon) {
					return true
				}
			}
		case *types2.Named:
			if visited[u] {
				return false
			}
			visited[u] = true
			if ni, ok := u.Underlying().(*types2.Interface); ok {
				if checkIface(ni, insideAnon) {
					peers[u] = true
					return true
				}
			}
		}
		return false
	}

	checkIface = func(it *types2.Interface, insideAnon bool) bool {
		if visited[it] {
			return false
		}
		visited[it] = true
		found := false
		for i := 0; i < it.NumEmbeddeds(); i++ {
			et := types2.Unalias(it.EmbeddedType(i))
			if et == root && insideAnon {
				found = true
				continue
			}
			if checkType(et, insideAnon) {
				found = true
			}
		}
		for i := 0; i < it.NumExplicitMethods(); i++ {
			m := it.ExplicitMethod(i)
			if checkType(m.Type(), insideAnon) {
				found = true
			}
		}
		return found
	}

	if checkIface(iface, false) {
		peers[root] = true
		return peers
	}
	return nil
}

func anonIfaceRefersToSelf(target *types2.Interface, cur *types2.Interface, visited map[types2.Type]bool) bool {
	if visited[cur] {
		return false
	}
	visited[cur] = true
	var scanType func(t types2.Type) bool
	scanType = func(t types2.Type) bool {
		t = types2.Unalias(t)
		switch u := t.(type) {
		case *types2.Interface:
			if u == target {
				return true
			}
			return anonIfaceRefersToSelf(target, u, visited)
		case *types2.Named:
			if visited[u] {
				return false
			}
			visited[u] = true
			if ni, ok := u.Underlying().(*types2.Interface); ok {
				return anonIfaceRefersToSelf(target, ni, visited)
			}
		case *types2.Signature:
			for i := 0; i < u.Params().Len(); i++ {
				if scanType(u.Params().At(i).Type()) {
					return true
				}
			}
			for i := 0; i < u.Results().Len(); i++ {
				if scanType(u.Results().At(i).Type()) {
					return true
				}
			}
		}
		return false
	}
	for i := 0; i < cur.NumEmbeddeds(); i++ {
		if scanType(cur.EmbeddedType(i)) {
			return true
		}
	}
	for i := 0; i < cur.NumExplicitMethods(); i++ {
		if scanType(cur.ExplicitMethod(i).Type()) {
			return true
		}
	}
	return false
}

func validateNoInterfaceUses(cp *frontend.CheckedPackage) []diag.Diagnostic {
	hasAnyNoIface := false
	for _, fm := range cp.Meta.FuncByObj {
		if fm != nil && fm.NoInterface {
			hasAnyNoIface = true
			break
		}
	}
	if !hasAnyNoIface {
		return nil
	}

	isNoIface := func(fn *types2.Func) bool {
		if fn == nil {
			return false
		}
		fm := cp.Meta.FuncByObj[fn.Origin()]
		return fm != nil && fm.NoInterface
	}

	checkConv := func(pos syntax.Pos, srcT, dstT types2.Type) *diag.Diagnostic {
		if srcT == nil || dstT == nil {
			return nil
		}
		dstIface, ok := dstT.Underlying().(*types2.Interface)
		if !ok || dstIface.NumMethods() == 0 {
			return nil
		}
		if _, srcIsIface := srcT.Underlying().(*types2.Interface); srcIsIface {
			return nil
		}
		for i := 0; i < dstIface.NumMethods(); i++ {
			m := dstIface.Method(i)
			obj, _, _ := types2.LookupFieldOrMethod(srcT, false, m.Pkg(), m.Name())
			fn, _ := obj.(*types2.Func)
			if isNoIface(fn) {
				qf := types2.RelativeTo(cp.Pkg)
				d := toolErr(spanOfPos(pos), "%s does not satisfy %s (%s method is marked 'nointerface')",
					types2.TypeString(srcT, qf), types2.TypeString(dstT, qf), m.Name())
				return &d
			}
		}
		return nil
	}

	var diags []diag.Diagnostic
	for _, f := range cp.Files {
		syntax.Inspect(f, func(n syntax.Node) bool {
			switch x := n.(type) {
			case *syntax.CallExpr:
				ftv, ok := cp.Info.Types[x.Fun]
				if !ok || ftv.Type == nil {
					return true
				}
				if sig, ok := ftv.Type.Underlying().(*types2.Signature); ok {
					for i, arg := range x.ArgList {
						if i >= sig.Params().Len() {
							break
						}
						atv := cp.Info.Types[arg]
						if d := checkConv(arg.Pos(), atv.Type, sig.Params().At(i).Type()); d != nil {
							diags = append(diags, *d)
						}
					}
				}
				// Check generic call type arguments against interface constraints.
				var nm *syntax.Name
				switch fun := x.Fun.(type) {
				case *syntax.Name:
					nm = fun
				case *syntax.SelectorExpr:
					nm = fun.Sel
				case *syntax.IndexExpr:
					if n2, ok := fun.X.(*syntax.Name); ok {
						nm = n2
					}
				}
				if nm != nil {
					if inst, ok := cp.Info.Instances[nm]; ok && inst.TypeArgs != nil {
						if fnObj, ok := cp.Info.Uses[nm].(*types2.Func); ok {
							if origSig, ok := fnObj.Type().(*types2.Signature); ok && origSig.TypeParams() != nil {
								for i := 0; i < origSig.TypeParams().Len() && i < inst.TypeArgs.Len(); i++ {
									cstr := origSig.TypeParams().At(i).Constraint()
									ta := inst.TypeArgs.At(i)
									if d := checkConv(x.Pos(), ta, cstr); d != nil {
										diags = append(diags, *d)
									}
								}
							}
						}
					}
				}
			case *syntax.VarDecl:
				if x.Type != nil && x.Values != nil {
					dtv := cp.Info.Types[x.Type]
					stv := cp.Info.Types[x.Values]
					if d := checkConv(x.Values.Pos(), stv.Type, dtv.Type); d != nil {
						diags = append(diags, *d)
					}
				}
			}
			return true
		})
	}
	return diags
}

func validateTypeAndFrameLimits(cp *frontend.CheckedPackage) []diag.Diagnostic {
	if cp.Layout == nil {
		return nil
	}
	const (
		maxChanElem   int64 = 1 << 16
		maxMapElem    int64 = 1 << 30
		maxAddrSpace  int64 = 1 << 50
		maxStackFrame int64 = 1 << 30
	)
	var diags []diag.Diagnostic

	sizeOf := func(t types2.Type) int64 {
		if t == nil {
			return 0
		}
		if _, isTP := t.(*types2.TypeParam); isTP {
			return 0
		}
		return cp.Layout.Sizeof(t)
	}

	checkChanMapType := func(pos syntax.Pos, t types2.Type) {
		if t == nil {
			return
		}
		switch u := t.Underlying().(type) {
		case *types2.Chan:
			sz := sizeOf(u.Elem())
			if sz < 0 || sz >= maxChanElem {
				diags = append(diags, toolErr(spanOfPos(pos), "channel element type too large (>64kB)"))
			}
		case *types2.Map:
			ksz := sizeOf(u.Key())
			if ksz < 0 || ksz >= maxMapElem {
				diags = append(diags, toolErr(spanOfPos(pos), "map key type too large"))
			}
			vsz := sizeOf(u.Elem())
			if vsz < 0 || vsz >= maxMapElem {
				diags = append(diags, toolErr(spanOfPos(pos), "map element type too large"))
			}
		}
	}

	// Track per-function frame sizes and simple leaf calls for inline frame growth (issue52697).
	funcFrameSize := make(map[*types2.Func]int64)
	funcDecls := make(map[*types2.Func]*syntax.FuncDecl)
	reportedHugeFrame := make(map[*types2.Func]bool)

	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			switch d := decl.(type) {
			case *syntax.TypeDecl:
				if d.Name == nil {
					continue
				}
				if tn, ok := cp.Info.Defs[d.Name].(*types2.TypeName); ok && tn != nil {
					if d.Type != nil {
						checkChanMapType(d.Pos(), tn.Type())
					}
					if _, isIface := tn.Type().Underlying().(*types2.Interface); !isIface {
						sz := sizeOf(tn.Type())
						if sz >= maxAddrSpace {
							diags = append(diags, toolErr(spanOfPos(d.Pos()), "type %s larger than address space", tn.Name()))
						}
					}
				}
			case *syntax.VarDecl:
				var vt types2.Type
				if d.Type != nil {
					vt = cp.Info.Types[d.Type].Type
				} else if d.Values != nil {
					vt = cp.Info.Types[d.Values].Type
				}
				if vt != nil {
					checkChanMapType(d.Pos(), vt)
					sz := sizeOf(vt)
					if sz >= maxAddrSpace {
						diags = append(diags, toolErr(spanOfPos(d.Pos()), "type %s larger than address space", vt))
					}
				}
			case *syntax.FuncDecl:
				var fnObj *types2.Func
				if d.Name != nil {
					fnObj, _ = cp.Info.Defs[d.Name].(*types2.Func)
				}
				if fnObj != nil {
					funcDecls[fnObj] = d
				}
				var total int64
				addSize := func(sz int64) {
					if sz < 0 || total < 0 || total > maxStackFrame*2 {
						total = maxStackFrame + 1
						return
					}
					total += sz
				}
				if d.Type != nil {
					// Check param & result chan/map types and frame contributions.
					if fnObj != nil {
						if sig, ok := fnObj.Type().(*types2.Signature); ok {
							if sig.Recv() != nil {
								checkChanMapType(d.Pos(), sig.Recv().Type())
								addSize(sizeOf(sig.Recv().Type()))
							}
							for i := 0; i < sig.Params().Len(); i++ {
								pt := sig.Params().At(i).Type()
								checkChanMapType(d.Pos(), pt)
								addSize(sizeOf(pt))
							}
							for i := 0; i < sig.Results().Len(); i++ {
								rt := sig.Results().At(i).Type()
								checkChanMapType(d.Pos(), rt)
								addSize(sizeOf(rt))
							}
						}
					}
				}
				if d.Body != nil {
					seenLocal := make(map[*types2.Var]bool)
					syntax.Inspect(d.Body, func(n syntax.Node) bool {
						switch x := n.(type) {
						case *syntax.FuncLit:
							return false
						case *syntax.CallExpr:
							if nm, ok := x.Fun.(*syntax.Name); ok && nm.Value == "make" && len(x.ArgList) > 0 {
								if _, isB := cp.Info.Uses[nm].(*types2.Builtin); isB {
									if tv, ok := cp.Info.Types[x.ArgList[0]]; ok {
										checkChanMapType(x.Pos(), tv.Type)
									}
								}
							}
						case *syntax.VarDecl:
							if x.Type != nil {
								checkChanMapType(x.Pos(), cp.Info.Types[x.Type].Type)
							}
							for _, nm := range x.NameList {
								if v, ok := cp.Info.Defs[nm].(*types2.Var); ok && !seenLocal[v] {
									seenLocal[v] = true
									addSize(sizeOf(v.Type()))
								}
							}
						case *syntax.AssignStmt:
							if x.Op == syntax.Def {
								var elems []syntax.Expr
								if le, ok := x.Lhs.(*syntax.ListExpr); ok {
									elems = le.ElemList
								} else if x.Lhs != nil {
									elems = []syntax.Expr{x.Lhs}
								}
								for _, el := range elems {
									if nm, ok := el.(*syntax.Name); ok {
										if v, ok := cp.Info.Defs[nm].(*types2.Var); ok && !seenLocal[v] {
											seenLocal[v] = true
											addSize(sizeOf(v.Type()))
										}
									}
								}
							}
						case *syntax.RangeClause:
							// `for _, b := range *x` where *x is a large array copies *x onto the stack!
							if x.X != nil {
								if tv, ok := cp.Info.Types[x.X]; ok && tv.Type != nil {
									if _, isArr := tv.Type.Underlying().(*types2.Array); isArr {
										addSize(sizeOf(tv.Type))
									}
								}
							}
						}
						return true
					})
				}
				if fnObj != nil {
					funcFrameSize[fnObj] = total
				}
				if total > maxStackFrame {
					diags = append(diags, toolErr(spanOfPos(d.Pos()), "stack frame too large (>1GB)"))
					if fnObj != nil {
						reportedHugeFrame[fnObj] = true
					}
				}
			}
		}
	}

	// Propagate inlined small-callee frame sizes into callers (e.g. issue52697.go: main calls g).
	for fnObj, fd := range funcDecls {
		if reportedHugeFrame[fnObj] || fd.Body == nil {
			continue
		}
		var inlineExtra int64
		syntax.Inspect(fd.Body, func(n syntax.Node) bool {
			if _, isLit := n.(*syntax.FuncLit); isLit {
				return false
			}
			ce, ok := n.(*syntax.CallExpr)
			if !ok {
				return true
			}
			if nm, ok := ce.Fun.(*syntax.Name); ok {
				if callee, ok := cp.Info.Uses[nm].(*types2.Func); ok && callee != fnObj {
					if cfd := funcDecls[callee]; cfd != nil && cfd.Body != nil && len(cfd.Body.List) <= 4 {
						if fsz := funcFrameSize[callee]; fsz > maxStackFrame {
							inlineExtra += fsz
						}
					}
				}
			}
			return true
		})
		if funcFrameSize[fnObj]+inlineExtra > maxStackFrame {
			diags = append(diags, toolErr(spanOfPos(fd.Pos()), "stack frame too large (>1GB)"))
		}
	}

	return diags
}

func validateNotInHeapTypeArgs(cp *frontend.CheckedPackage) []diag.Diagnostic {
	var diags []diag.Diagnostic
	for nm, inst := range cp.Info.Instances {
		if inst.TypeArgs == nil {
			continue
		}
		for i := 0; i < inst.TypeArgs.Len(); i++ {
			ta := types2.Unalias(inst.TypeArgs.At(i))
			named, ok := ta.(*types2.Named)
			if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
				continue
			}
			if named.Obj().Pkg().Path() == "runtime/cgo" && named.Obj().Name() == "Incomplete" {
				diags = append(diags, toolErr(spanOfPos(nm.Pos()), "cannot use incomplete (or unallocatable) type as a type argument: runtime/cgo.Incomplete"))
			}
		}
	}
	return diags
}
