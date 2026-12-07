package driver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/driver/diag"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/mir/coro"
	"github.com/xgo-dev/llgo2/target"
)

// ToolCompileRequest configures `llgo2 tool compile [flags] <files.go...>`.
type ToolCompileRequest struct {
	WorkDir         string
	Files           []string
	ImportDirs      []string
	PkgPath         string
	OutputPath      string
	GoVersion       string
	LangExplicit    bool
	UnlimitedErrors bool
	Complete        bool
	Std             bool
	GoExperiment    string
	GOROOT          string
	Target          *target.Spec
	Backend         backend.Backend
	Opts            backend.Options
	ErrorCheck      bool // Skip backend codegen when only checking diagnostics
}

// ToolCompileResult holds formatted diagnostics from ToolCompile.
type ToolCompileResult struct {
	Diagnostics []string
}

func findEnclosingModule(startDir string) *ModuleInfo {
	absDir, err := filepath.Abs(startDir)
	if err != nil {
		return &ModuleInfo{RootDir: startDir}
	}
	cur := absDir
	for {
		if _, serr := os.Stat(filepath.Join(cur, "go.mod")); serr == nil {
			if m, perr := ParseGoMod(cur); perr == nil {
				return m
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return &ModuleInfo{RootDir: absDir}
}

// ToolCompile implements `llgo2 tool compile`, parsing and type-checking the
// provided Go source files with llgo2's official syntax + types2 frontend and
// (when no errors occur and Backend != nil) compiling through HIR -> MIR -> LLVM.
func ToolCompile(req ToolCompileRequest) (*ToolCompileResult, error) {
	if len(req.Files) == 0 {
		return nil, fmt.Errorf("tool compile: no input .go files")
	}
	if req.Target == nil {
		return nil, fmt.Errorf("tool compile: Target spec is required")
	}
	goVer := req.GoVersion
	if goVer == "" {
		goVer = "go1.27"
	}
	workDir := req.WorkDir
	if workDir == "" {
		workDir = filepath.Dir(req.Files[0])
	}

	sources := make([]frontend.SourceFile, 0, len(req.Files))
	for _, f := range req.Files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		sources = append(sources, frontend.SourceFile{
			Name: f,
			Src:  string(raw),
		})
	}

	modInfo := findEnclosingModule(workDir)
	loader := NewLoader(modInfo, req.GOROOT, req.Target, nil)
	imp := &toolCompileImporter{
		loader:     loader,
		workDir:    workDir,
		importDirs: req.ImportDirs,
		goVer:      goVer,
		target:     req.Target,
		checked:    make(map[string]*frontend.CheckedPackage),
		hirPkgs:    make(map[string]*hir.Package),
		inProgress: make(map[string]bool),
	}

	pkgPath := req.PkgPath
	if pkgPath == "" {
		pkgPath = "main"
	}
	cp, checkErr := frontend.ParseAndCheck(frontend.Config{
		PkgPath:                   pkgPath,
		PkgDir:                    filepath.Dir(req.Files[0]),
		GoVersion:                 goVer,
		Target:                    req.Target,
		Importer:                  imp,
		ContinueAfterSyntaxErrors: true,
	}, sources)

	extraDiags := validateToolCompile(cp, sources, req, goVer)
	if checkErr != nil || len(extraDiags) > 0 {
		allItems := collectToolCompileDiags(cp, extraDiags, sources, req, goVer)
		res := &ToolCompileResult{Diagnostics: allItems}
		if len(res.Diagnostics) == 0 && checkErr != nil {
			res.Diagnostics = append(res.Diagnostics, checkErr.Error())
		}
		if checkErr == nil {
			checkErr = fmt.Errorf("tool compile: %d errors", len(res.Diagnostics))
		}
		return res, checkErr
	}

	if req.Backend != nil && !req.ErrorCheck {
		hirPkg := hir.BuildWithDepsAndAST(cp, imp.hirPkgs, imp.checked)
		hirBlob, err := hir.Encode(hirPkg)
		if err != nil {
			return nil, err
		}
		reader, err := hir.Open(hirBlob)
		if err != nil {
			return nil, err
		}
		unit, err := buildBackendUnit(reader, req.Target, false, int(req.Opts.OptLevel), false, nil, nil, nil, nil, unitBuildExtra{
			maySuspendExt: &coro.ExternalMaySuspend{WholeProgram: false},
		})
		if err != nil {
			return nil, err
		}
		opts := req.Opts
		opts.EmitObject = true
		compRes, err := req.Backend.CompileUnit(unit, opts)
		if err != nil {
			return nil, err
		}
		if req.OutputPath != "" && len(compRes.Object) > 0 {
			if err := os.WriteFile(req.OutputPath, compRes.Object, 0o644); err != nil {
				return nil, err
			}
		}
	}
	return &ToolCompileResult{}, nil
}

func formatToolCompileDiag(d diag.Diagnostic) string {
	if d.Span.File == "" {
		return d.Message
	}
	if d.Span.StartCol > 0 {
		return fmt.Sprintf("%s:%d:%d: %s", d.Span.File, d.Span.StartLine, d.Span.StartCol, d.Message)
	}
	return fmt.Sprintf("%s:%d: %s", d.Span.File, d.Span.StartLine, d.Message)
}

type toolCompileImporter struct {
	loader     *Loader
	workDir    string
	importDirs []string
	goVer      string
	target     *target.Spec
	checked    map[string]*frontend.CheckedPackage
	hirPkgs    map[string]*hir.Package
	inProgress map[string]bool
}

func (ti *toolCompileImporter) Import(path string) (*types2.Package, error) {
	return ti.ImportFrom(path, ti.workDir, 0)
}

func (ti *toolCompileImporter) ImportFrom(impPath, srcDir string, _ types2.ImportMode) (*types2.Package, error) {
	if impPath == "unsafe" {
		return types2.Unsafe, nil
	}
	norm := strings.TrimPrefix(impPath, "./")
	if cp, ok := ti.checked[norm]; ok {
		return cp.Pkg, nil
	}
	if ti.inProgress[norm] {
		return nil, fmt.Errorf("import cycle involving %q", impPath)
	}
	ti.inProgress[norm] = true
	defer delete(ti.inProgress, norm)

	// 1. Check local sibling directories/files ONLY for relative imports (`./`, `../`) or `-I` dirs,
	//    so stdlib imports like "errors" or "iter" never collide with GOROOT/test/errors.go!
	var localDir string
	var localSingleFile string
	isRel := strings.HasPrefix(impPath, "./") || strings.HasPrefix(impPath, "../")
	if isRel || len(ti.importDirs) > 0 {
		searchDirs := make([]string, 0, len(ti.importDirs)+2)
		if isRel {
			if srcDir != "" {
				searchDirs = append(searchDirs, srcDir)
			}
			if ti.workDir != "" && ti.workDir != srcDir {
				searchDirs = append(searchDirs, ti.workDir)
			}
		}
		searchDirs = append(searchDirs, ti.importDirs...)
		for _, base := range searchDirs {
			cand := filepath.Join(base, filepath.FromSlash(norm))
			if st, err := os.Stat(cand); err == nil && st.IsDir() {
				localDir = cand
				break
			}
			if isRel {
				if st, err := os.Stat(cand + ".go"); err == nil && !st.IsDir() {
					localSingleFile = cand + ".go"
					break
				}
			}
		}
	}

	var sources []frontend.SourceFile
	var pkgDir string
	impGoVer := ti.goVer
	if localDir != "" {
		pkgDir = localDir
		entries, err := os.ReadDir(localDir)
		if err != nil {
			return nil, err
		}
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			full := filepath.Join(localDir, name)
			raw, rerr := os.ReadFile(full)
			if rerr != nil {
				return nil, rerr
			}
			src := string(raw)
			if !ti.loader.matchFilenameOSArch(name) || !ti.loader.matchBuildConstraint(src) {
				continue
			}
			sources = append(sources, frontend.SourceFile{Name: full, Src: src})
		}
	} else if localSingleFile != "" {
		pkgDir = filepath.Dir(localSingleFile)
		raw, rerr := os.ReadFile(localSingleFile)
		if rerr != nil {
			return nil, rerr
		}
		sources = append(sources, frontend.SourceFile{Name: localSingleFile, Src: string(raw)})
	} else {
		pf, err := ti.loader.loadSinglePackage(impPath)
		if err != nil {
			return nil, err
		}
		if err := pf.EnsureSources(); err != nil {
			return nil, err
		}
		pkgDir = pf.Dir
		sources = pf.Sources
		if pf.IsStd || pf.GoVersion != "" {
			if pf.IsStd {
				impGoVer = ti.loader.stdGoVersion()
			} else {
				impGoVer = pf.GoVersion
			}
		}
	}

	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:                  norm,
		PkgDir:                   pkgDir,
		GoVersion:                impGoVer,
		Target:                   ti.target,
		Importer:                 ti,
		DisableUnusedImportCheck: true,
	}, sources)
	if err != nil {
		return nil, err
	}
	ti.checked[norm] = cp
	ti.hirPkgs[norm] = hir.BuildWithDepsAndAST(cp, ti.hirPkgs, ti.checked)
	return cp.Pkg, nil
}
