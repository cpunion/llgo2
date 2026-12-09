// Package frontend implements llgo2's strict single-pass Go 1.20-1.28 frontend
// (Route B): upstream-synced official syntax + types2 with inline PragmaHandler
// directive parsing, side-table FrontMeta, canonical *layout.Context, and
// centralized validation of all LLGo semantic deltas (D1-D6).
package frontend

import (
	"fmt"
	"go/constant"
	"io"
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/driver/diag"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/layout"
	"github.com/xgo-dev/llgo2/meta"
	"github.com/xgo-dev/llgo2/target"
)

// SourceFile is an in-memory Go source file fed to the single-pass parser.
type SourceFile struct {
	Name string
	Src  string
}

// Config configures single-pass parsing and type checking for one package.
type Config struct {
	PkgPath                   string
	PkgDir                    string // Optional filesystem directory (used to resolve //go:embed)
	GoVersion                 string // e.g. "go1.20", "go1.22", "go1.24", "go1.26", "go1.28"
	Target                    *target.Spec
	Importer                  types2.Importer
	DisableUnusedImportCheck  bool // Used when loading body-stripped API stubs from exportcache
	ContinueAfterSyntaxErrors bool // Used by `llgo2 tool compile` errorcheck to also report types2 errors
}

// CheckedPackage is the complete output of the single-pass frontend.
type CheckedPackage struct {
	Pkg       *types2.Package
	PkgDir    string
	Files     []*syntax.File
	Info      *types2.Info
	Meta      *meta.FrontMeta
	Layout    *layout.Context
	Target    *target.Spec
	GoVersion string
	Diags     *diag.Bag
}

// ParseAndCheck parses all files in a single pass (attaching typed
// *directive.Pragma objects inline via syntax.PragmaHandler — zero re-parsing),
// runs types2 with the canonical *layout.Context as types2.Config.Sizes, and
// validates all LLGo directives and semantic deltas.
func ParseAndCheck(cfg Config, sources []SourceFile) (*CheckedPackage, error) {
	if cfg.Target == nil {
		return nil, fmt.Errorf("frontend: Target spec is required")
	}
	if cfg.GoVersion == "" {
		cfg.GoVersion = "go1.28"
	}

	bag := &diag.Bag{}
	fm := meta.NewFrontMeta()
	lay := layout.NewContext(cfg.Target, fm)

	files := make([]*syntax.File, 0, len(sources))
	var fileLinks []fileLinkEntry
	for _, sf := range sources {
		f, links, err := parseOne(sf, bag)
		if err != nil && !bag.HasErrors() {
			bag.Errorf("E0001", diag.Span{File: sf.Name, StartLine: 1, StartCol: 1}, "%v", err)
		}
		if f != nil {
			files = append(files, f)
		}
		if len(links) > 0 {
			fileLinks = append(fileLinks, links...)
		}
	}
	hasHardSyntaxErr := false
	for _, d := range bag.Items {
		if d.Severity == diag.SeverityError && strings.HasPrefix(d.Message, "syntax error") {
			hasHardSyntaxErr = true
			break
		}
	}
	if bag.HasErrors() && (!cfg.ContinueAfterSyntaxErrors || hasHardSyntaxErr || len(files) == 0) {
		return &CheckedPackage{Files: files, Meta: fm, Layout: lay, Target: cfg.Target, GoVersion: cfg.GoVersion, Diags: bag}, bag
	}

	// Pre-register declaration pragmas and type calling conventions BEFORE
	// types2 runs so that compile-time unsafe.Sizeof/Offsetof queries see exact
	// LLGo layout (1-word //llgo:cdecl func ptr, 4B Wasm32 legacy C structs).
	precollectPragmas(files, fm, bag)

	info := &types2.Info{
		Types:        make(map[syntax.Expr]types2.TypeAndValue),
		Instances:    make(map[*syntax.Name]types2.Instance),
		Defs:         make(map[*syntax.Name]types2.Object),
		Uses:         make(map[*syntax.Name]types2.Object),
		Implicits:    make(map[syntax.Node]types2.Object),
		Selections:   make(map[*syntax.SelectorExpr]*types2.Selection),
		Scopes:       make(map[syntax.Node]*types2.Scope),
		FileVersions: make(map[*syntax.PosBase]string),
	}

	imp := cfg.Importer
	if imp == nil {
		imp = builtinImporter{}
	}
	tcfg := &types2.Config{
		GoVersion:                cfg.GoVersion,
		Sizes:                    lay,
		Importer:                 imp,
		DisableUnusedImportCheck: cfg.DisableUnusedImportCheck,
		Error: func(err error) {
			if te, ok := err.(types2.Error); ok {
				bag.Errorf("E0100", spanFromPos(te.Pos), "%s", te.Msg)
				return
			}
			bag.Errorf("E0100", diag.Span{}, "%v", err)
		},
	}

	pkgPath := cfg.PkgPath
	if pkgPath == "" && len(files) > 0 && files[0].PkgName != nil {
		pkgPath = files[0].PkgName.Value
	}
	pkg, _ := tcfg.Check(pkgPath, files, info)

	// Bind pragmas onto checked types2 objects and validate LLGo semantic rules.
	if pkg != nil {
		bindAndValidateMeta(pkg, files, fileLinks, info, fm, cfg.Target, bag)
	}

	cp := &CheckedPackage{
		Pkg:       pkg,
		PkgDir:    cfg.PkgDir,
		Files:     files,
		Info:      info,
		Meta:      fm,
		Layout:    lay,
		Target:    cfg.Target,
		GoVersion: cfg.GoVersion,
		Diags:     bag,
	}
	if bag.HasErrors() {
		return cp, bag
	}
	return cp, nil
}

type fileLinkEntry struct {
	pos  syntax.Pos
	spec directive.LinkSpec
}

// parseOne parses a single file with an inline PragmaHandler so every directive
// comment is parsed strictly ONCE during lexical/syntax scanning.
func parseOne(sf SourceFile, bag *diag.Bag) (*syntax.File, []fileLinkEntry, error) {
	base := syntax.NewFileBase(sf.Name)
	errh := func(err error) {
		if se, ok := err.(syntax.Error); ok {
			bag.Errorf("E0002", spanFromPos(se.Pos), "%s", se.Msg)
			return
		}
		bag.Errorf("E0002", diag.Span{File: sf.Name}, "%v", err)
	}
	var fileLinks []fileLinkEntry
	pragh := func(pos syntax.Pos, blank bool, text string, old syntax.Pragma) syntax.Pragma {
		// syntax passes comment text starting with "go:" or full "//..." depending on comment form;
		// normalize to "//..." for directive.ParseLine.
		raw := text
		if !strings.HasPrefix(raw, "//") {
			raw = "//" + raw
		}
		d, ok, err := directive.ParseLine(raw, uint32(pos.Line()), uint32(pos.Col()))
		if !ok {
			return old
		}
		var p *directive.Pragma
		if prev, ok := old.(*directive.Pragma); ok && prev != nil {
			p = prev
		} else {
			p = &directive.Pragma{}
		}
		prevLinks := len(p.Links)
		p.Apply(d, err)
		for i := prevLinks; i < len(p.Links); i++ {
			if p.Links[i].Local != "" {
				fileLinks = append(fileLinks, fileLinkEntry{pos: pos, spec: p.Links[i]})
			}
		}
		return p
	}
	r := strings.NewReader(sf.Src)
	f, err := syntax.Parse(base, r, errh, pragh, syntax.CheckBranches)
	return f, fileLinks, err
}

func precollectPragmas(files []*syntax.File, fm *meta.FrontMeta, bag *diag.Bag) {
	for _, f := range files {
		if p, ok := f.Pragma.(*directive.Pragma); ok && p != nil {
			fm.NodePragma[f] = p
			reportPragmaDiagnostics(f.Pos(), p, bag)
			if p.SkipAll {
				fm.Pkg.SkipAll = true
			}
			for _, name := range p.SkipNames {
				fm.Pkg.SkipNames[name] = true
			}
		}
		for _, decl := range f.DeclList {
			switch d := decl.(type) {
			case *syntax.TypeDecl:
				if p, ok := d.Pragma.(*directive.Pragma); ok && p != nil {
					fm.NodePragma[d] = p
					reportPragmaDiagnostics(d.Pos(), p, bag)
					if p.CallConv != directive.CallConvGo && d.Name != nil {
						_, isStruct := d.Type.(*syntax.StructType)
						fm.TypeByName[d.Name.Value] = &meta.TypeMeta{
							CallConv:   p.CallConv,
							LegacyDecl: isStruct,
						}
					}
				}
			case *syntax.FuncDecl:
				if p, ok := d.Pragma.(*directive.Pragma); ok && p != nil {
					fm.NodePragma[d] = p
					reportPragmaDiagnostics(d.Pos(), p, bag)
				}
			case *syntax.VarDecl:
				if p, ok := d.Pragma.(*directive.Pragma); ok && p != nil {
					fm.NodePragma[d] = p
					reportPragmaDiagnostics(d.Pos(), p, bag)
				}
			}
		}
	}
}

func bindAndValidateMeta(pkg *types2.Package, files []*syntax.File, fileLinks []fileLinkEntry, info *types2.Info, fm *meta.FrontMeta, spec *target.Spec, bag *diag.Bag) {
	// 1. Inspect package-level LLGoPackage and LLGoFiles constants.
	if c, ok := pkg.Scope().Lookup("LLGoPackage").(*types2.Const); ok {
		val := c.Val()
		if val != nil && val.Kind() == constant.String {
			kind, arg := directive.ParsePackageKind(constant.StringVal(val))
			fm.Pkg.Kind = kind
			fm.Pkg.KindArg = arg
			if kind == directive.PkgPyModule {
				fm.Pkg.PyModule = arg
			}
		} else {
			fm.Pkg.Kind = directive.PkgLLGo
		}
	}
	if c, ok := pkg.Scope().Lookup("LLGoFiles").(*types2.Const); ok {
		val := c.Val()
		if val == nil || val.Kind() != constant.String {
			bag.Errorf("E0201", spanFromPos(c.Pos()), "LLGoFiles must be a string constant")
		} else {
			fs, err := directive.ParseLLGoFiles(constant.StringVal(val))
			if err != nil {
				bag.Errorf("E0202", spanFromPos(c.Pos()), "%v", err)
			} else {
				fm.Pkg.Files = &fs
			}
		}
	}

	// 2. Bind declaration pragmas onto types2 objects & validate semantic deltas.
	for _, f := range files {
		for _, decl := range f.DeclList {
			switch d := decl.(type) {
			case *syntax.TypeDecl:
				obj, _ := info.Defs[d.Name].(*types2.TypeName)
				if obj == nil {
					continue
				}
				if tm, ok := fm.TypeByName[d.Name.Value]; ok {
					if tm.CallConv == directive.CallConvStdcall && !spec.IsWindows() {
						bag.Errorf("E0204", spanFromPos(d.Pos()), "//llgo:stdcall is only supported on Windows targets (current: %s/%s)", spec.GOOS, spec.GOARCH)
					}
					fm.TypeByObj[obj] = tm
				}

			case *syntax.FuncDecl:
				fn, _ := info.Defs[d.Name].(*types2.Func)
				if fn == nil {
					continue
				}
				p := fm.NodePragma[d]
				hasBody := d.Body != nil
				fmeta := &meta.FuncMeta{HasBody: hasBody}
				if p != nil {
					fmeta.NoInline = p.NoInline
					fmeta.NoSplit = p.NoSplit
					fmeta.NoEscape = p.NoEscape
					fmeta.UintptrEscape = p.UintptrEscape
					fmeta.NoInterface = p.NoInterface
					fmeta.NonBlocking = p.NonBlocking
					fmeta.ClosureEnv = p.ClosureEnv
					fmeta.WasmImport = p.WasmImport
					fmeta.WasmExport = p.WasmExport
					fmeta.Export = p.Export
					if p.WasmImportErr != nil {
						bag.Errorf("E0205", spanFromPos(d.Pos()), "%v", p.WasmImportErr)
					}
					for i := range p.Links {
						ls := p.Links[i]
						if !matchFuncLinkLocal(ls.Local, fn) {
							continue
						}
						validateFuncLink(ls, fn, hasBody, fm, spec, d.Pos(), fmeta, bag)
					}
				}
				fm.FuncByObj[fn] = fmeta

			case *syntax.VarDecl:
				p := fm.NodePragma[d]
				if p == nil {
					continue
				}
				for _, name := range d.NameList {
					v, _ := info.Defs[name].(*types2.Var)
					if v == nil {
						continue
					}
					vmeta := &meta.VarMeta{
						Locality:      p.Locality,
						EmbedPatterns: p.EmbedPatterns,
					}
					for i := range p.Links {
						ls := p.Links[i]
						if ls.Local != "" && ls.Local != v.Name() {
							continue
						}
						validateVarLink(ls, d.Values != nil, fm.Pkg.Kind, pkg.Path(), spec, d.Pos(), vmeta, bag)
					}
					fm.VarByObj[v] = vmeta
				}
			}
		}
	}

	// 3. Bind standalone / file-level `//go:linkname localname target` directives
	// (e.g. grouped at the bottom of syscall_darwin_libSystem.go with no following decl).
	if len(fileLinks) > 0 {
		varHasInit := make(map[*types2.Var]bool)
		for _, f := range files {
			for _, decl := range f.DeclList {
				if vd, ok := decl.(*syntax.VarDecl); ok && vd.Values != nil {
					for _, name := range vd.NameList {
						if v, ok := info.Defs[name].(*types2.Var); ok && v != nil {
							varHasInit[v] = true
						}
					}
				}
			}
		}
		for _, fl := range fileLinks {
			ls := fl.spec
			obj := pkg.Scope().Lookup(ls.Local)
			if obj == nil {
				if m := lookupMethodByLinkLocal(pkg, ls.Local); m != nil {
					obj = m
				}
			}
			if obj == nil {
				continue
			}
			switch o := obj.(type) {
			case *types2.Func:
				fmeta := fm.FuncByObj[o]
				if fmeta == nil {
					fmeta = &meta.FuncMeta{}
					fm.FuncByObj[o] = fmeta
				}
				if fmeta.Link == nil {
					validateFuncLink(ls, o, fmeta.HasBody, fm, spec, fl.pos, fmeta, bag)
				}
			case *types2.Var:
				vmeta := fm.VarByObj[o]
				if vmeta == nil {
					vmeta = &meta.VarMeta{}
					fm.VarByObj[o] = vmeta
				}
				if vmeta.Link == nil {
					validateVarLink(ls, varHasInit[o], fm.Pkg.Kind, pkg.Path(), spec, fl.pos, vmeta, bag)
				}
			}
		}
	}
}

func validateFuncLink(ls directive.LinkSpec, fn *types2.Func, hasBody bool, fm *meta.FrontMeta, spec *target.Spec, pos syntax.Pos, fmeta *meta.FuncMeta, bag *diag.Bag) {
	// For //llgo:link, Go requires a placeholder body (ignored by llgo2).
	if ls.Directive == "llgo:link" && !hasBody {
		bag.Errorf("E0210", spanFromPos(pos), "//llgo:link requires a Go placeholder body; use //go:linkname for bodyless prototypes")
		return
	}
	switch ls.Namespace {
	case directive.LinkStdcall:
		if !spec.IsWindows() {
			bag.Errorf("E0204", spanFromPos(pos), "stdcall.%s is only supported on Windows targets (current: %s/%s)", ls.Symbol, spec.GOOS, spec.GOARCH)
			return
		}
	case directive.LinkPy:
		if hasBody {
			bag.Errorf("E0211", spanFromPos(pos), "py.%s linkname cannot have a Go function body", ls.Symbol)
			return
		}
		if fm.Pkg.Kind != directive.PkgPyModule || fm.Pkg.PyModule == "" {
			bag.Errorf("E0212", spanFromPos(pos), "py.%s requires package constant LLGoPackage = \"py.<module>\"", ls.Symbol)
			return
		}
	case directive.LinkLLGo:
		op, ok := directive.LookupLLGoBuiltin(ls.Symbol)
		if !ok {
			bag.Errorf("E0213", spanFromPos(pos), "unknown llgo compiler instruction %q", ls.Target)
			return
		}
		fmeta.BuiltinOp = op
	case directive.LinkLLVM:
		intr, ok := directive.LookupLLVMIntrinsic(ls.Symbol)
		if !ok {
			bag.Errorf("E0214", spanFromPos(pos), "invalid LLVM intrinsic name %q", ls.Symbol)
			return
		}
		if sig, ok := fn.Type().(*types2.Signature); ok {
			if sig.Recv() != nil || sig.TypeParams().Len() != 0 || sig.Variadic() {
				bag.Errorf("E0215", spanFromPos(pos), "LLVM intrinsic %q requires a non-generic, non-variadic function without a receiver", ls.Symbol)
				return
			}
		}
		fmeta.LLVMIntrinsic = &intr
	case directive.LinkC:
		if directive.IsAllowlistedNonBlockingC(ls.Symbol) {
			fmeta.NonBlocking = true
		}
	}
	lsCopy := ls
	fmeta.Link = &lsCopy
}

func matchFuncLinkLocal(local string, fn *types2.Func) bool {
	if local == "" || local == fn.Name() {
		return true
	}
	sig, ok := fn.Type().(*types2.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	rt := types2.Unalias(sig.Recv().Type())
	if ptr, isPtr := rt.(*types2.Pointer); isPtr {
		if named, ok := types2.Unalias(ptr.Elem()).(*types2.Named); ok && named.Obj() != nil {
			tname := named.Obj().Name()
			if local == "(*"+tname+")."+fn.Name() || local == "*"+tname+"."+fn.Name() {
				return true
			}
		}
		return false
	}
	if named, ok := rt.(*types2.Named); ok && named.Obj() != nil {
		return local == named.Obj().Name()+"."+fn.Name()
	}
	return false
}

func lookupMethodByLinkLocal(pkg *types2.Package, local string) *types2.Func {
	dot := strings.LastIndexByte(local, '.')
	if dot <= 0 || dot+1 >= len(local) {
		return nil
	}
	recvPart := strings.TrimSpace(local[:dot])
	methName := strings.TrimSpace(local[dot+1:])
	wantPtr := false
	if strings.HasPrefix(recvPart, "(*") && strings.HasSuffix(recvPart, ")") {
		recvPart = strings.TrimSpace(recvPart[2 : len(recvPart)-1])
		wantPtr = true
	} else if strings.HasPrefix(recvPart, "*") {
		recvPart = strings.TrimSpace(recvPart[1:])
		wantPtr = true
	}
	tn, ok := pkg.Scope().Lookup(recvPart).(*types2.TypeName)
	if !ok {
		return nil
	}
	named, ok := types2.Unalias(tn.Type()).(*types2.Named)
	if !ok {
		return nil
	}
	for i := 0; i < named.NumMethods(); i++ {
		m := named.Method(i)
		if m == nil || m.Name() != methName {
			continue
		}
		if sig, ok := m.Type().(*types2.Signature); ok && sig.Recv() != nil {
			_, isPtr := types2.Unalias(sig.Recv().Type()).(*types2.Pointer)
			if isPtr == wantPtr {
				return m
			}
		}
	}
	return nil
}

func validateVarLink(ls directive.LinkSpec, hasInit bool, pkgKind directive.PackageKind, pkgPath string, spec *target.Spec, pos syntax.Pos, vmeta *meta.VarMeta, bag *diag.Bag) {
	switch ls.Namespace {
	case directive.LinkGo:
		if !hasInit && ls.Symbol != "" {
			if pkgKind == directive.PkgDeclOnly || pkgKind == directive.PkgLinkExtern || pkgKind == directive.PkgLinkIR ||
				strings.HasPrefix(ls.Symbol, "_cgo_") ||
				strings.HasPrefix(ls.Local, "__cgo_") ||
				strings.HasPrefix(ls.Local, "_cgo_") ||
				(strings.Contains(ls.Symbol, ".") && !strings.HasPrefix(ls.Symbol, pkgPath+".")) {
				vmeta.Extern = true
			}
		}
	case directive.LinkC:
		if hasInit {
			bag.Errorf("E0220", spanFromPos(pos), "extern C.%s variable cannot have a Go initializer", ls.Symbol)
			return
		}
		vmeta.Extern = true
	case directive.LinkStdcall:
		if !spec.IsWindows() {
			bag.Errorf("E0204", spanFromPos(pos), "stdcall.%s variable is only supported on Windows targets", ls.Symbol)
			return
		}
		if hasInit {
			bag.Errorf("E0220", spanFromPos(pos), "extern stdcall.%s variable cannot have a Go initializer", ls.Symbol)
			return
		}
		vmeta.Extern = true
	case directive.LinkPy:
		if hasInit {
			bag.Errorf("E0220", spanFromPos(pos), "extern py.%s variable cannot have a Go initializer", ls.Symbol)
			return
		}
		vmeta.Extern = true
	case directive.LinkLLGo, directive.LinkLLVM:
		bag.Errorf("E0221", spanFromPos(pos), "%s linkname is not allowed on variables", ls.Namespace)
		return
	}
	lsCopy := ls
	vmeta.Link = &lsCopy
}

func reportPragmaDiagnostics(pos syntax.Pos, p *directive.Pragma, bag *diag.Bag) {
	sp := spanFromPos(pos)
	for _, w := range p.Warnings {
		bag.Warnf("W0200", sp, "%s", w)
	}
	for _, e := range p.Errors {
		bag.Errorf("E0200", sp, "%v", e)
	}
}

func spanFromPos(pos syntax.Pos) diag.Span {
	if !pos.IsKnown() {
		return diag.Span{}
	}
	return diag.Span{
		File:      pos.RelFilename(),
		StartLine: uint32(pos.RelLine()),
		StartCol:  uint32(pos.RelCol()),
	}
}

// ParseOnlyReader is a tiny helper for callers wanting single-pass syntax
// parsing from an io.Reader without full type checking.
func ParseOnlyReader(name string, r io.Reader) (*syntax.File, *diag.Bag) {
	data, err := io.ReadAll(r)
	bag := &diag.Bag{}
	if err != nil {
		bag.Errorf("E0001", diag.Span{File: name}, "%v", err)
		return nil, bag
	}
	f, _, err := parseOne(SourceFile{Name: name, Src: string(data)}, bag)
	if err != nil && !bag.HasErrors() {
		bag.Errorf("E0001", diag.Span{File: name}, "%v", err)
	}
	return f, bag
}

type builtinImporter struct{}

func (builtinImporter) Import(path string) (*types2.Package, error) {
	if path == "unsafe" {
		return types2.Unsafe, nil
	}
	return nil, fmt.Errorf("cannot import %q without a configured Importer", path)
}
