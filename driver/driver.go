// Package driver provides the pure-Go 1.20 compiler SDK orchestrating
// Workspace Loading -> Frontend -> Unified HIR -> Content-Addressed Cache ->
// Flat Arena Go-MIR -> Pluggable Backend -> Linker.
package driver

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/coro"
	"github.com/xgo-dev/llgo2/mir/gcpass"
	"github.com/xgo-dev/llgo2/mir/pass"
	"github.com/xgo-dev/llgo2/target"
)

// CompileRequest describes a single-package compilation job for the SDK.
type CompileRequest struct {
	PkgPath    string
	GoVersion  string
	Target     *target.Spec
	Sources    []frontend.SourceFile
	Importer   types2.Importer
	Backend    backend.Backend
	Opts       backend.Options
	RuntimeC   string
	OutputPath string
	ExtraLibs  []string
}

// BuildModuleRequest describes a full multi-package module build with optional
// GOROOT standard library reuse, source overlays, LLGoFiles native compilation,
// and persistent ActionID incremental caching.
type BuildModuleRequest struct {
	ModuleDir  string
	EntryPkg   string // e.g. "." or "./cmd/app"
	GOROOT     string
	Target     *target.Spec
	Backend    backend.Backend
	Opts       backend.Options
	CacheDir   string
	Overlay    map[string]string
	RuntimeC   string
	OutputPath string
	ExtraLibs  []string
}

// BuildStats reports incremental cache effectiveness for a BuildModule run.
type BuildStats struct {
	TotalPackages  int
	CacheHits      int
	CacheMisses    int
	SkippedCodegen []string
	CompiledPkgs   []string
}

// CompilePackage runs Frontend -> Unified HIR -> Flat Go-MIR -> Verify -> Backend
// for a single package.
func CompilePackage(req CompileRequest) (*backend.Result, error) {
	if req.Backend == nil {
		return nil, fmt.Errorf("driver: Backend is required")
	}
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   req.PkgPath,
		GoVersion: req.GoVersion,
		Target:    req.Target,
		Importer:  req.Importer,
	}, req.Sources)
	if err != nil {
		return nil, err
	}

	hirPkg := hir.Build(cp)
	blob, err := hir.Encode(hirPkg)
	if err != nil {
		return nil, err
	}
	reader, err := hir.Open(blob)
	if err != nil {
		return nil, err
	}
	unit, err := buildBackendUnit(reader, req.Target, true, int(req.Opts.OptLevel))
	if err != nil {
		return nil, err
	}
	return req.Backend.CompileUnit(unit, req.Opts)
}

// BuildExecutable compiles a single package and links it into an executable.
func BuildExecutable(req CompileRequest) (*backend.Result, error) {
	req.Opts.EmitObject = true
	res, err := CompilePackage(req)
	if err != nil {
		return nil, err
	}
	if len(res.Object) == 0 {
		return nil, fmt.Errorf("driver: backend produced empty object file")
	}
	if req.OutputPath == "" {
		return nil, fmt.Errorf("driver: OutputPath is required")
	}
	tmpDir, err := os.MkdirTemp("", "llgo2-link-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	objPath := filepath.Join(tmpDir, "pkg.o")
	if err := os.WriteFile(objPath, res.Object, 0o644); err != nil {
		return nil, err
	}
	if err := linkObjects([]string{objPath}, req.RuntimeC, req.ExtraLibs, req.OutputPath); err != nil {
		return nil, err
	}
	return res, nil
}

// BuildModule discovers, incrementally compiles (using Unified HIR + ActionID
// disk caching), compiles any LLGoFiles native companion sources, and links a
// multi-package Go module into a native executable.
func BuildModule(req BuildModuleRequest) (*BuildStats, error) {
	if req.Backend == nil {
		return nil, fmt.Errorf("driver: Backend is required")
	}
	mod, err := ParseGoMod(req.ModuleDir)
	if err != nil {
		return nil, err
	}
	cache, err := NewCache(req.CacheDir)
	if err != nil {
		return nil, err
	}
	loader := NewLoader(mod, req.GOROOT, req.Target, req.Overlay)
	pkgs, err := loader.LoadGraph(req.EntryPkg)
	if err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("", "llgo2-mod-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	stats := &BuildStats{TotalPackages: len(pkgs)}
	checkedPkgs := make(map[string]*types2.Package)
	checkedASTs := make(map[string]*frontend.CheckedPackage)
	depHIRs := make(map[string]*hir.Package)
	actionIDs := make(map[string]string)
	var objFiles []string
	var initSyms []string
	var mainSym string
	var mainIsCoro bool
	var extraLinkFlags []string

	imp := &mapImporter{pkgs: checkedPkgs}
	targetFP := req.Target.Fingerprint()

	for idx, pf := range pkgs {
		// Pre-read any companion native files under _wrap/ if referenced so ActionID tracks them.
		nativeDigests := collectNativeFiles(pf.Dir)
		aid := ComputeActionID(pf, targetFP, req.Opts.OptLevel, actionIDs, nativeDigests)
		actionIDs[pf.ImportPath] = aid

		// Fast path: check persistent ActionID cache (skip MIR & LLVM codegen on hit!).
		// Note: importers in this invocation may still need types2.Package if a downstream
		// package misses cache; we lazily type-check only if a downstream package needs it.
		if reader, cachedObj, hit := cache.Lookup(aid); hit {
			stats.CacheHits++
			stats.SkippedCodegen = append(stats.SkippedCodegen, pf.ImportPath)
			depHIRs[pf.ImportPath] = reader.Pkg
			objFiles = append(objFiles, cachedObj)
			if reader.Pkg.HasInit {
				initSyms = append(initSyms, reader.Pkg.Path+".init")
			}
			if reader.Pkg.Name == "main" {
				mainSym = reader.Pkg.Path + ".main"
			}
			if reader.Pkg.LLGoFiles != nil {
				nfObjs, err := compileLLGoFiles(pf.Dir, reader.Pkg.LLGoFiles, tmpDir, idx)
				if err != nil {
					return stats, err
				}
				objFiles = append(objFiles, nfObjs...)
			}
			// Register lazy types2 loader for this package in case a downstream package misses cache.
			imp.lazyLoaders = append(imp.lazyLoaders, lazyPkg{pf: pf, spec: req.Target})
			continue
		}

		// Cache miss: full single-pass frontend -> Unified HIR -> Flat Go-MIR -> LLVM 22!
		stats.CacheMisses++
		stats.CompiledPkgs = append(stats.CompiledPkgs, pf.ImportPath)

		cp, err := frontend.ParseAndCheck(frontend.Config{
			PkgPath:   pf.ImportPath,
			GoVersion: pf.GoVersion,
			Target:    req.Target,
			Importer:  imp,
		}, pf.Sources)
		if err != nil {
			return stats, fmt.Errorf("package %s: %w", pf.ImportPath, err)
		}
		checkedPkgs[pf.ImportPath] = cp.Pkg
		checkedASTs[pf.ImportPath] = cp

		hirPkg := hir.BuildWithDepsAndAST(cp, depHIRs, checkedASTs)
		hirPkg.ActionID = aid
		depHIRs[pf.ImportPath] = hirPkg
		hirBlob, err := hir.Encode(hirPkg)
		if err != nil {
			return stats, err
		}
		reader, err := hir.Open(hirBlob)
		if err != nil {
			return stats, err
		}

		// Do not synthesize C main inside the package archive itself; we synthesize a
		// dedicated entry object at link time that calls all initSyms in dependency order.
		unit, err := buildBackendUnit(reader, req.Target, false, int(req.Opts.OptLevel))
		if err != nil {
			return stats, err
		}
		opts := req.Opts
		opts.EmitObject = true
		res, err := req.Backend.CompileUnit(unit, opts)
		if err != nil {
			return stats, fmt.Errorf("codegen %s: %w", pf.ImportPath, err)
		}

		var objPath string
		if cache != nil {
			objPath, err = cache.Store(aid, hirBlob, res.Object)
			if err != nil {
				return stats, err
			}
		} else {
			objPath = filepath.Join(tmpDir, fmt.Sprintf("pkg_%d.o", idx))
			if err := os.WriteFile(objPath, res.Object, 0o644); err != nil {
				return stats, err
			}
		}
		objFiles = append(objFiles, objPath)

		if reader.Pkg.HasInit {
			initSyms = append(initSyms, reader.Pkg.Path+".init")
		}
		if reader.Pkg.Name == "main" {
			mainSym = reader.Pkg.Path + ".main"
			if unit.EntryMainIsCoro {
				mainSym = unit.EntryMain
				mainIsCoro = true
			}
		}
		if reader.Pkg.LLGoFiles != nil {
			nfObjs, err := compileLLGoFiles(pf.Dir, reader.Pkg.LLGoFiles, tmpDir, idx)
			if err != nil {
				return stats, err
			}
			objFiles = append(objFiles, nfObjs...)
		}
		if reader.Pkg.PkgKind == directive.PkgLinkExtern && reader.Pkg.PkgArg != "" {
			extraLinkFlags = append(extraLinkFlags, strings.Fields(reader.Pkg.PkgArg)...)
		}
	}

	if mainSym == "" {
		return stats, fmt.Errorf("driver: entry package is not package main")
	}

	// Emit tiny entry object invoking __llgo2_rt_init -> initSyms... -> mainSym.
	entryUnit := &backend.Unit{
		PkgPath:         "__llgo2_entry",
		Target:          req.Target,
		Types:           []hir.TypeDesc{{Kind: hir.TypeInvalid}},
		EntryMain:       mainSym,
		EntryMainIsCoro: mainIsCoro,
		InitSyms:        initSyms,
	}
	entryRes, err := req.Backend.CompileUnit(entryUnit, backend.Options{OptLevel: req.Opts.OptLevel, EmitObject: true})
	if err != nil {
		return stats, fmt.Errorf("driver: entry object failed: %w", err)
	}
	entryObj := filepath.Join(tmpDir, "entry.o")
	if err := os.WriteFile(entryObj, entryRes.Object, 0o644); err != nil {
		return stats, err
	}
	objFiles = append(objFiles, entryObj)

	allLibs := append(append([]string(nil), req.ExtraLibs...), extraLinkFlags...)
	if err := linkObjects(objFiles, req.RuntimeC, allLibs, req.OutputPath); err != nil {
		return stats, err
	}
	return stats, nil
}

func buildBackendUnit(reader *hir.Reader, spec *target.Spec, synthMain bool, optLevel int) (*backend.Unit, error) {
	unit := &backend.Unit{
		PkgPath: reader.Pkg.Path,
		Target:  spec,
		Types:   reader.Pkg.Types,
	}

	for _, vt := range reader.Pkg.VTables {
		ms := make([]string, len(vt.Methods))
		for i, m := range vt.Methods {
			ms[i] = reader.Pkg.Str(m)
		}
		unit.VTables = append(unit.VTables, backend.VTableDecl{
			Sym:      reader.Pkg.Str(vt.Sym),
			TypeHash: vt.TypeHash,
			Methods:  ms,
		})
	}

	for _, g := range reader.Pkg.Globals {
		unit.Globals = append(unit.Globals, backend.GlobalDecl{
			Sym:        reader.Pkg.Str(g.Sym),
			Type:       g.Type,
			IsExternal: g.Extern,
		})
	}
	for _, ex := range reader.Pkg.Externals {
		if ex.IsGlobal {
			unit.Globals = append(unit.Globals, backend.GlobalDecl{
				Sym:        reader.Pkg.Str(ex.Sym),
				Type:       ex.GlobalType,
				IsExternal: true,
			})
		} else {
			unit.Decls = append(unit.Decls, backend.FuncDecl{
				Sym:         reader.Pkg.Str(ex.Sym),
				ParamTypes:  ex.ParamTypes,
				ResultTypes: ex.ResultTypes,
				IsExternal:  true,
			})
		}
	}

	paramTypesBySym := make(map[string][]hir.TypeID)
	resultTypeBySym := make(map[string]hir.TypeID)

	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		goName := reader.Pkg.Str(fs.Name)
		if fs.BuiltinOp != directive.BuiltinNone {
			continue
		}
		isExternal := (fs.Flags & hir.FlagHasBody) == 0
		sym := reader.Pkg.Str(fs.Sym)
		if sym == "" {
			sym = goName
		}

		paramTypesBySym[sym] = fs.ParamTypes
		if len(fs.ResultTypes) == 1 {
			resultTypeBySym[sym] = fs.ResultTypes[0]
		} else if len(fs.ResultTypes) > 1 {
			// Register tuple result type if needed for async multi-return.
			fields := make([]hir.FieldDesc, len(fs.ResultTypes))
			var off int64
			hasPtr := false
			for ri, rt := range fs.ResultTypes {
				fields[ri] = hir.FieldDesc{Type: rt, Offset: off}
				if int(rt) < len(reader.Pkg.Types) {
					off += reader.Pkg.Types[rt].Size
					if reader.Pkg.Types[rt].HasPointers {
						hasPtr = true
					}
				}
			}
			tupID := hir.TypeID(len(reader.Pkg.Types))
			reader.Pkg.Types = append(reader.Pkg.Types, hir.TypeDesc{
				Kind:        hir.TypeTuple,
				Size:        off,
				Align:       int64(spec.PointerSize),
				HasPointers: hasPtr,
				Fields:      fields,
			})
			resultTypeBySym[sym] = tupID
		}

		unit.Decls = append(unit.Decls, backend.FuncDecl{
			Sym:           sym,
			GoName:        goName,
			ParamTypes:    fs.ParamTypes,
			ResultTypes:   fs.ResultTypes,
			LinkNamespace: fs.LinkNamespace,
			VariadicC:     (fs.Flags & hir.FlagVariadicC) != 0,
			IsExternal:    isExternal,
		})

		if !isExternal {
			body, err := reader.DecodeBody(fs.ID)
			if err != nil {
				return nil, err
			}
			mfn, err := mir.BuildFunc(reader.Pkg, fs, body, spec)
			if err != nil {
				return nil, err
			}
			mfn.Name = sym
			if err := mir.Verify(mfn); err != nil {
				return nil, fmt.Errorf("MIR verification failed for %s: %w", sym, err)
			}
			if optLevel > 0 {
				pOpts := pass.DefaultOptions(optLevel)
				pOpts.Pkg = reader.Pkg
				if err := pass.RunFunc(mfn, reader.Pkg.Types, pOpts, nil); err != nil {
					return nil, fmt.Errorf("MIR pass failed for %s: %w", sym, err)
				}
			}
			unit.Funcs = append(unit.Funcs, mfn)
			if synthMain && reader.Pkg.Name == "main" && goName == "main" {
				unit.EntryMain = sym
			}
			if synthMain && (fs.Flags&hir.FlagIsInit) != 0 {
				unit.InitSyms = append(unit.InitSyms, sym)
			}
		}
	}

	// Stage M4: Pure-Go stackless coroutine lowering (mir/coro) for any Async/Spawned functions.
	loweredFuncs, loweredMap, coroAnalysis, err := coro.LowerUnit(unit.Funcs, reader.Pkg, paramTypesBySym, resultTypeBySym, int64(spec.PointerSize))
	if err != nil {
		return nil, err
	}
	unit.Funcs = loweredFuncs
	unit.Types = reader.Pkg.Types

	// Register prototypes for synthesized $alloc / $resume / $spawn functions.
	int32Tid := findOrAddInt32(reader.Pkg)
	unit.Types = reader.Pkg.Types
	for _, lf := range loweredMap {
		unit.Decls = append(unit.Decls,
			backend.FuncDecl{
				Sym:         lf.AllocName,
				ParamTypes:  lf.ParamTypes,
				ResultTypes: []hir.TypeID{lf.Layout.PtrTypeID},
			},
			backend.FuncDecl{
				Sym:         lf.ResumeName,
				ParamTypes:  []hir.TypeID{lf.Layout.PtrTypeID},
				ResultTypes: []hir.TypeID{int32Tid},
			},
			backend.FuncDecl{
				Sym:        lf.SpawnName,
				ParamTypes: lf.ParamTypes,
			},
		)
	}
	if unit.EntryMain != "" && coroAnalysis.IsAsync(unit.EntryMain) {
		if lf, ok := loweredMap[unit.EntryMain]; ok {
			unit.EntryMain = lf.SpawnName
			unit.EntryMainIsCoro = true
		}
	}

	if optLevel > 0 && synthMain && unit.EntryMain != "" {
		roots := make([]string, 0, 1+len(unit.InitSyms))
		roots = append(roots, unit.EntryMain)
		roots = append(roots, unit.InitSyms...)
		for _, vt := range unit.VTables {
			roots = append(roots, vt.Methods...)
		}
		for _, lf := range loweredMap {
			roots = append(roots, lf.AllocName, lf.ResumeName, lf.SpawnName)
		}
		// Preserve C/Wasm exported functions (symbol has no package dot prefix).
		for _, fn := range unit.Funcs {
			if !strings.Contains(fn.Name, ".") {
				roots = append(roots, fn.Name)
			}
		}
		unit.Funcs = pass.PruneDeadFuncs(unit.Funcs, roots, nil)
	}

	// Compute exact GC pointer descriptors (PtrData + 64-word Bitmap) for every type.
	unit.TypeGC = make([]backend.TypeGCInfo, len(unit.Types))
	for i := range unit.Types {
		desc := gcpass.ComputeTypeGCDesc(unit.Types, hir.TypeID(i), int64(spec.PointerSize))
		var bm uint64
		if len(desc.Bitmap) > 0 {
			bm = desc.Bitmap[0]
		}
		unit.TypeGC[i] = backend.TypeGCInfo{
			PtrData: desc.PtrData,
			Bitmap:  bm,
		}
	}

	return unit, nil
}

func findOrAddInt32(pkg *hir.Package) hir.TypeID {
	for i := 1; i < len(pkg.Types); i++ {
		if pkg.Types[i].Kind == hir.TypeInt32 && pkg.Types[i].Name == 0 {
			return hir.TypeID(i)
		}
	}
	id := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt32, Size: 4, Align: 4})
	return id
}

func compileLLGoFiles(pkgDir string, spec *directive.FilesSpec, tmpDir string, pkgIdx int) ([]string, error) {
	var objs []string
	var extraFlags []string
	if spec.CFlags != "" {
		expanded, err := expandWhitelistedFlags(spec.CFlags)
		if err != nil {
			return nil, err
		}
		extraFlags = strings.Fields(expanded)
	}
	for fi, rel := range spec.Files {
		srcPath := filepath.Join(pkgDir, filepath.FromSlash(rel))
		ext := strings.ToLower(filepath.Ext(srcPath))
		cc := "clang"
		if ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".mm" {
			cc = "clang++"
		}
		objOut := filepath.Join(tmpDir, fmt.Sprintf("native_%d_%d.o", pkgIdx, fi))
		args := append([]string{"-c"}, extraFlags...)
		args = append(args, srcPath, "-o", objOut)
		cmd := exec.Command(cc, args...)
		cmd.Dir = pkgDir
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("driver: compile LLGoFiles %s failed: %v\n%s", rel, err, string(out))
		}
		objs = append(objs, objOut)
	}
	return objs, nil
}

func expandWhitelistedFlags(flags string) (string, error) {
	if err := directive.ValidateCommandSubst(flags); err != nil {
		return "", err
	}
	var out strings.Builder
	for i := 0; i < len(flags); i++ {
		if i+1 < len(flags) && flags[i] == '$' && flags[i+1] == '(' {
			end := strings.IndexByte(flags[i+2:], ')')
			if end < 0 {
				return "", fmt.Errorf("unterminated $(...)")
			}
			cmdStr := strings.TrimSpace(flags[i+2 : i+2+end])
			parts := strings.Fields(cmdStr)
			res, err := exec.Command(parts[0], parts[1:]...).Output()
			if err != nil {
				return "", fmt.Errorf("expand %q: %w", cmdStr, err)
			}
			out.WriteString(strings.TrimSpace(string(res)))
			i += 2 + end
			continue
		}
		out.WriteByte(flags[i])
	}
	return out.String(), nil
}

func collectNativeFiles(dir string) map[string][]byte {
	wrapDir := filepath.Join(dir, "_wrap")
	entries, err := os.ReadDir(wrapDir)
	if err != nil {
		return nil
	}
	out := make(map[string][]byte)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(wrapDir, e.Name())); err == nil {
			out[e.Name()] = data
		}
	}
	return out
}

func linkObjects(objs []string, runtimeC string, extraLibs []string, outputPath string) error {
	args := append([]string(nil), objs...)
	if runtimeC != "" {
		args = append(args, runtimeC)
	}
	args = append(args, "-lm")
	args = append(args, extraLibs...)
	args = append(args, "-o", outputPath)
	cmd := exec.Command("clang", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("driver: link failed: %v\n%s", err, string(out))
	}
	return nil
}

type lazyPkg struct {
	pf   *PackageFiles
	spec *target.Spec
}

type mapImporter struct {
	pkgs        map[string]*types2.Package
	lazyLoaders []lazyPkg
}

func (m *mapImporter) Import(path string) (*types2.Package, error) {
	if path == "unsafe" {
		return types2.Unsafe, nil
	}
	if p, ok := m.pkgs[path]; ok {
		return p, nil
	}
	for _, lp := range m.lazyLoaders {
		if lp.pf.ImportPath == path {
			cp, err := frontend.ParseAndCheck(frontend.Config{
				PkgPath:   lp.pf.ImportPath,
				GoVersion: lp.pf.GoVersion,
				Target:    lp.spec,
				Importer:  m,
			}, lp.pf.Sources)
			if err != nil {
				return nil, err
			}
			m.pkgs[path] = cp.Pkg
			return cp.Pkg, nil
		}
	}
	return nil, fmt.Errorf("package %q not compiled yet", path)
}
