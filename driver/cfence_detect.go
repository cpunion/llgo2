package driver

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/hir/reach"
)

// graphHasCCallbackPreCgo performs a fast syntactic scan of non-std packages in
// the build graph before cgo preprocessing to decide whether generated *.cgo2.c
// direct wrappers need per-site C-boundary unwind-fence checks.
//
// When no package in the program registers a C->Go callback (//export,
// //go:cgo_export_*, Go-defined //go:linkname ... C.xxx, Go func callbacks
// passed to C linknames, or package "plugin"), C cannot call back into Go to
// panic() or runtime.Goexit(), so *.cgo2.c emits ZERO fence branches/trampolines.
func graphHasCCallbackPreCgo(pkgs []*PackageFiles, extraPkgs map[string]*PackageFiles) bool {
	for _, pf := range pkgs {
		if pf == nil {
			continue
		}
		if pf.ImportPath == "plugin" {
			return true
		}
		if pf.IsStd && extraPkgs[pf.ImportPath] == nil {
			continue
		}
		if err := pf.EnsureSources(); err != nil {
			continue
		}
		for _, sf := range pf.Sources {
			if sourceHasCCallbackPreCgo(sf.Src) {
				return true
			}
		}
	}
	return false
}

func sourceHasCCallbackPreCgo(src string) bool {
	if strings.Contains(src, "//go:cgo_export_dynamic") || strings.Contains(src, "//go:cgo_export_static") {
		return true
	}
	hasLinkC := false
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "//export ") {
			return true
		}
		if !hasLinkC && (strings.HasPrefix(t, "//go:linkname ") || strings.HasPrefix(t, "//llgo:link ")) {
			if strings.Contains(t, " C.") || strings.Contains(t, " stdcall.") {
				hasLinkC = true
			}
		}
	}
	if !hasLinkC {
		return false
	}
	// Parse AST only for files that actually declare C./stdcall. linknames.
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, parser.ParseComments)
	if err != nil || file == nil {
		return true // Conservative fallback on unparseable source.
	}
	// Collect local func-type aliases (e.g. `type CmpFn func(...)`) in this file.
	localFuncTypes := make(map[string]bool)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name == nil {
				continue
			}
			if _, isFn := ts.Type.(*ast.FuncType); isFn {
				localFuncTypes[ts.Name.Name] = true
			}
		}
	}
	// Collect Go function names bound to C./stdcall. via //go:linkname or //llgo:link.
	cLinkedFuncs := make(map[string]bool)
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			t := strings.TrimSpace(c.Text)
			if strings.HasPrefix(t, "//go:linkname ") || strings.HasPrefix(t, "//llgo:link ") {
				fields := strings.Fields(t)
				if len(fields) >= 3 && (strings.HasPrefix(fields[2], "C.") || strings.HasPrefix(fields[2], "stdcall.")) {
					cLinkedFuncs[fields[1]] = true
				}
			}
		}
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil || !cLinkedFuncs[fn.Name.Name] {
			continue
		}
		// Go-defined function exported into C/stdcall namespace (`//go:linkname cb C.cb` with body).
		if fn.Body != nil {
			return true
		}
		// External C function accepting a Go func callback parameter.
		if fn.Type != nil && fn.Type.Params != nil {
			for _, field := range fn.Type.Params.List {
				switch ft := field.Type.(type) {
				case *ast.FuncType:
					return true
				case *ast.Ident:
					if localFuncTypes[ft.Name] {
						return true
					}
				}
			}
		}
	}
	return false
}

// pkgHasHIRCCallback reports whether pkg registers any reachable C->Go callback
// (//export, _cgoexp_*, Go-defined CallConvC/LinkC export, external LinkC/LinkStdcall
// declaration taking a hir.TypeSignature Go callback parameter, or package "plugin").
// When keepFuncs is non-nil (from closed-world reachability), unreachable unused
// binding declarations (e.g. unreferenced c.Qsort in github.com/goplus/lib/c)
// are ignored so callback-free programs importing C header bindings stay at
// literal zero overhead.
func pkgHasHIRCCallback(pkg *hir.Package, keepFuncs map[hir.FuncID]bool) bool {
	if pkg == nil || pkg.Path == "runtime" {
		return false
	}
	if pkg.Path == "plugin" {
		return true
	}
	isInternalForeign := func(sym string) bool {
		return sym == "" ||
			strings.HasPrefix(sym, "__llgo2_") ||
			strings.HasPrefix(sym, "_llgo2_") ||
			strings.HasPrefix(sym, "_cgo_")
	}
	hasFuncSigParam := func(params []hir.TypeID) bool {
		for _, pt := range params {
			if int(pt) < len(pkg.Types) && pkg.Types[pt].Kind == hir.TypeSignature {
				return true
			}
		}
		return false
	}
	for i := range pkg.Funcs {
		fs := &pkg.Funcs[i]
		if keepFuncs != nil && !keepFuncs[fs.ID] {
			continue
		}
		sym := pkg.Str(fs.Sym)
		if strings.HasPrefix(sym, "_cgoexp_") {
			return true
		}
		if (fs.Flags & hir.FlagExport) != 0 {
			return true
		}
		if fs.LinkNamespace == directive.LinkC || fs.LinkNamespace == directive.LinkStdcall {
			if isInternalForeign(sym) {
				continue
			}
			if (fs.Flags & hir.FlagHasBody) != 0 {
				return true
			}
			if hasFuncSigParam(fs.ParamTypes) {
				return true
			}
		}
	}
	for i := range pkg.Externals {
		ex := &pkg.Externals[i]
		if ex.IsGlobal {
			continue
		}
		if ex.LinkNamespace != directive.LinkC && ex.LinkNamespace != directive.LinkStdcall {
			continue
		}
		sym := pkg.Str(ex.Sym)
		if isInternalForeign(sym) {
			continue
		}
		if hasFuncSigParam(ex.ParamTypes) {
			return true
		}
	}
	return false
}

// graphHasHIRCCallback computes the exact whole-program HasCCallback fact across
// all reachable packages in the build graph from resolved Unified HIR.
func graphHasHIRCCallback(pkgs []*PackageFiles, hirReaders map[string]*hir.Reader, reachRep *reach.Report) bool {
	for _, pf := range pkgs {
		if pf == nil {
			continue
		}
		var keepFuncs map[hir.FuncID]bool
		if reachRep != nil {
			if !reachRep.ReachablePkgs[pf.ImportPath] {
				continue
			}
			keepFuncs = reachRep.ReachableFuncs[pf.ImportPath]
		}
		if pf.ImportPath == "plugin" {
			return true
		}
		if r := hirReaders[pf.ImportPath]; r != nil && pkgHasHIRCCallback(r.Pkg, keepFuncs) {
			return true
		}
	}
	return false
}
