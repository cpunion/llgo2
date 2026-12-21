// Package driver provides the pure-Go 1.20 compiler SDK orchestrating
// Workspace Loading -> Frontend -> Unified HIR -> Content-Addressed Cache ->
// Flat Arena Go-MIR -> Pluggable Backend -> Linker.
package driver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/obj"
	"github.com/xgo-dev/llgo2/backend/plan9asm"
	"github.com/xgo-dev/llgo2/driver/builddag"
	"github.com/xgo-dev/llgo2/driver/cgo"
	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/driver/firmware"
	"github.com/xgo-dev/llgo2/driver/wasmpack"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/hir/reach"
	"github.com/xgo-dev/llgo2/internal/fsutil"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/mir/coro"
	"github.com/xgo-dev/llgo2/target"
)

// CompileRequest describes a single-package compilation job for the SDK.
type CompileRequest struct {
	PkgPath    string
	GoVersion  string
	Target     *target.Spec
	Sources    []frontend.SourceFile
	Importer   types2.Importer
	Backend         backend.Backend
	Opts            backend.Options
	GOROOT          string
	RuntimeC        string
	OutputPath      string
	CompileOnly     bool // Compile all packages to object files without linking
	forceRuntime    bool // Internal retry flag when HIR needs GOROOT runtime builtins
	ExtraLibs       []string
	StringOverrides map[string]string // -ldflags -X pkg.var=val
	FieldTrackSym   string            // -ldflags -k=pkg.var (with GOEXPERIMENT=fieldtrack)
}

// BuildModuleRequest describes a full multi-package module build with optional
// GOROOT standard library reuse, source overlays, sibling native compilation,
// and persistent ActionID incremental caching.
type BuildModuleRequest struct {
	ModuleDir       string
	EntryPkg        string   // e.g. "." or "./cmd/app"
	EntryFiles      []string // Optional explicit .go files (e.g. `llgo2 build a.go b.go`)
	GOROOT          string
	Target          *target.Spec
	Backend         backend.Backend
	Opts            backend.Options
	CacheDir        string
	Overlay         map[string]string
	ExtraPkgs       map[string]*PackageFiles // Optional in-memory package overrides (used by TestModule)
	RuntimeC        string
	OutputPath      string
	CompileOnly     bool   // Compile all packages to object files without linking
	ModFile         string // Optional explicit go.mod path (-modfile)
	ModMode         string // Optional -mod mode ("readonly", "vendor", "mod")
	BuildMode       string // "", "default", "exe", "c-archive", "c-shared"
	ForceRebuild    bool   // -a: bypass build cache lookups
	VerbosePkgs     bool   // -v: print compiled package import paths
	forceRuntime    bool   // Internal retry flag when HIR needs GOROOT runtime builtins
	ExtraLibs       []string
	StringOverrides   map[string]string // -ldflags -X pkg.var=val
	FieldTrackSym     string            // -ldflags -k=pkg.var (with GOEXPERIMENT=fieldtrack)
	DebugArtifactMode string            // "", "inline", "external", "none" (Wasm DWARF packaging)
	PclntabMode       string            // "", "inline", "external" (Wasm .pclntab sidecar)
	PclntabLoad       string            // "", "lazy", "eager" (Wasm external .pclntab loader mode)
	Session           *BuildSession     // Optional shared session for multi-package DAG builds & tests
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
	res, _, err := compilePackageWithMeta(req)
	return res, err
}

func compilePackageWithMeta(req CompileRequest) (*backend.Result, bool, error) {
	if req.Backend == nil {
		return nil, false, fmt.Errorf("driver: Backend is required")
	}
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   req.PkgPath,
		GoVersion: req.GoVersion,
		Target:    req.Target,
		Importer:  req.Importer,
	}, req.Sources)
	if err != nil {
		return nil, false, err
	}

	hirPkg := hir.Build(cp)
	blob, err := hir.Encode(hirPkg)
	if err != nil {
		return nil, false, err
	}
	reader, err := hir.Open(blob)
	if err != nil {
		return nil, false, err
	}
	hasCCallback := pkgHasHIRCCallback(reader.Pkg, nil)
	unit, err := buildBackendUnit(reader, req.Target, true, int(req.Opts.OptLevel), false, nil, nil, nil, nil, unitBuildExtra{
		hasCCallback: hasCCallback,
	})
	if err != nil {
		return nil, false, err
	}
	res, err := req.Backend.CompileUnit(unit, req.Opts)
	return res, hasCCallback, err
}

// BuildExecutable compiles a single package and links it into an executable.
func BuildExecutable(req CompileRequest) (*backend.Result, error) {
	req.Opts.EmitObject = true
	isFreestanding := req.Target != nil && (req.Target.IsWasm() || req.Target.Embedded)
	if isFreestanding {
		req.Opts.FunctionSections = true
	}
	goroot := req.GOROOT
	if goroot == "" {
		goroot = os.Getenv("GOROOT")
	}
	if goroot == "" {
		goroot = runtime.GOROOT()
	}
	if !isFreestanding && sourcesNeedRuntimeForSinglePkg(req.Sources) && goroot != "" {
		// Go maps, UTF-8 rune codecs, and complex128 division reuse unmodified GOROOT runtime.
		tmpMod, err := os.MkdirTemp("", "llgo2-single-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmpMod)
		goVer := req.GoVersion
		if goVer == "" {
			goVer = "go1.26"
		}
		goModVer := strings.TrimPrefix(goVer, "go")
		if err := os.WriteFile(filepath.Join(tmpMod, "go.mod"), []byte("module "+req.PkgPath+"\n\ngo "+goModVer+"\n"), 0o644); err != nil {
			return nil, err
		}
		for i, sf := range req.Sources {
			name := filepath.Base(sf.Name)
			if name == "" || !strings.HasSuffix(name, ".go") {
				name = fmt.Sprintf("src_%d.go", i)
			}
			if err := os.WriteFile(filepath.Join(tmpMod, name), []byte(sf.Src), 0o644); err != nil {
				return nil, err
			}
		}
		cacheDir := os.Getenv("LLGO2_CACHE")
		if cacheDir == "" {
			if userCache, cerr := os.UserCacheDir(); cerr == nil {
				cacheDir = filepath.Join(userCache, "llgo2", "build-cache")
			}
		}
		if _, err := BuildModule(BuildModuleRequest{
			ModuleDir:       tmpMod,
			EntryPkg:        ".",
			GOROOT:          goroot,
			Target:          req.Target,
			Backend:         req.Backend,
			Opts:            req.Opts,
			CacheDir:        cacheDir,
			RuntimeC:        req.RuntimeC,
			OutputPath:      req.OutputPath,
			ExtraLibs:       req.ExtraLibs,
			StringOverrides: req.StringOverrides,
			FieldTrackSym:   req.FieldTrackSym,
		}); err != nil {
			return nil, err
		}
		return &backend.Result{}, nil
	}
	res, hasCCallback, err := compilePackageWithMeta(req)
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
	if isFreestanding {
		rtObj := ""
		if req.RuntimeC != "" {
			var rerr error
			rtObj, rerr = compileRuntimeForTarget(req.RuntimeC, req.Target, req.Target.Fingerprint(), req.Opts.OptLevel, tmpDir)
			if rerr != nil {
				return nil, rerr
			}
		}
		if err := linkObjectsForTarget(req.Target, "", []string{objPath}, rtObj, req.ExtraLibs, req.OutputPath, false); err != nil {
			return nil, err
		}
		return res, nil
	}
	if err := linkObjectsForTarget(req.Target, "", []string{objPath}, req.RuntimeC, req.ExtraLibs, req.OutputPath, hasCCallback); err != nil {
		return nil, err
	}
	return res, nil
}

// BuildModule discovers, incrementally compiles (using Unified HIR + ActionID
// disk caching), compiles any sibling native companion sources, and links a
// multi-package Go module into a native executable.
func BuildModule(req BuildModuleRequest) (*BuildStats, error) {
	if req.Backend == nil {
		return nil, fmt.Errorf("driver: Backend is required")
	}
	entryPkg := req.EntryPkg
	mod, err := ParseGoModWithOptions(req.ModuleDir, req.ModFile, req.ModMode)
	if err != nil && os.IsNotExist(err) {
		absDir, aerr := filepath.Abs(req.ModuleDir)
		if aerr != nil {
			absDir = req.ModuleDir
		}
		// Walk upward looking for enclosing go.mod (or go.work).
		if modDir, ok := findEnclosingGoMod(absDir, true); ok {
			if m, perr := ParseGoModWithOptions(modDir, req.ModFile, req.ModMode); perr == nil {
				mod = m
				err = nil
				if len(req.EntryFiles) == 0 && (entryPkg == "" || entryPkg == ".") {
					if rel, rerr := filepath.Rel(modDir, absDir); rerr == nil && rel != "" && rel != "." {
						entryPkg = "./" + filepath.ToSlash(rel)
					}
				}
			}
		}
		if err != nil {
			// Ad-hoc directory or explicit .go file(s) outside any module (like GOROOT/test).
			goVer := "go1.26"
			if m := detectGOROOTMinor(req.GOROOT); m >= 20 {
				goVer = fmt.Sprintf("go1.%d", m)
			}
			modPath := "command-line-arguments"
			if detectAdHocPackageName(absDir, req.EntryFiles) == "main" {
				modPath = "main"
			}
			mod = &ModuleInfo{
				RootDir:   absDir,
				Module:    modPath,
				GoVersion: goVer,
				ModMode:   req.ModMode,
				Replaces:  make(map[string]string),
			}
			err = nil
		}
	}
	if err != nil {
		return nil, err
	}
	cacheDirForStore := req.CacheDir
	if req.ForceRebuild {
		cacheDirForStore = ""
	}
	cache, err := NewCache(cacheDirForStore)
	if err != nil {
		return nil, err
	}
	var expStore *exportcache.Store
	if req.Session != nil && req.Session.ExpStore != nil && !req.ForceRebuild {
		expStore = req.Session.ExpStore
	} else if cacheDirForStore != "" {
		expStore = exportcache.New(filepath.Join(cacheDirForStore, "exp"))
	}
	prof := os.Getenv("LLGO2_PROFILE") != ""
	profDetail := os.Getenv("LLGO2_PROFILE") == "2"
	t0 := time.Now()
	if req.Opts.GOROOTMinor == 0 && req.GOROOT != "" {
		req.Opts.GOROOTMinor = detectGOROOTMinor(req.GOROOT)
	}
	embedNativePCLN := req.PclntabMode != "external" && req.PclntabMode != "none"
	if req.Target != nil && !req.Target.IsWasm() && !req.Target.Embedded {
		switch req.PclntabMode {
		case "external":
			req.Opts.ForceLineTables = true
		case "none":
			if !req.Opts.DebugInfo {
				req.Opts.DisableLineTables = true
			}
		}
	}
	loader := NewLoader(mod, req.GOROOT, req.Target, req.Overlay)
	loader.Exp = expStore
	loader.ForceRuntime = req.forceRuntime
	extraPkgs := make(map[string]*PackageFiles, len(req.ExtraPkgs)+1)
	for k, v := range req.ExtraPkgs {
		extraPkgs[k] = v
	}
	if len(req.EntryFiles) > 0 {
		pf, ferr := loadExplicitFilesPackage(mod.Module, mod.GoVersion, req.ModuleDir, req.EntryFiles)
		if ferr != nil {
			return nil, ferr
		}
		extraPkgs[mod.Module] = pf
		entryPkg = "."
	}
	loader.ExtraPkgs = extraPkgs
	pkgs, err := loader.LoadGraph(entryPkg)
	if err != nil {
		return nil, err
	}
	tLoad := time.Now()

	tmpDir, err := os.MkdirTemp("", "llgo2-mod-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	// Preprocess any packages importing "C" via driver/cgo BEFORE specialization
	// and DAG compilation, adding newly introduced deps (e.g. runtime/cgo, syscall).
	cgoObjsByPath := make(map[string][]string)
	cgoFlagsByPath := make(map[string][]string)
	cgoReqsByPath := make(map[string]cgo.Request)
	var preCgoHasCCallback bool
	pkgs, preCgoHasCCallback, err = preprocessCgoGraph(loader, pkgs, req, tmpDir, cgoObjsByPath, cgoFlagsByPath, cgoReqsByPath)
	if err != nil {
		return nil, err
	}
	tCgo := time.Now()

	targetFP := req.Target.Fingerprint()
	if req.Opts.DebugInfo {
		targetFP += ":g"
	}
	// Precompute ActionIDs before specialization so we know whether every
	// non-entry dependency already has cached HIR. When all deps are cached
	// (warm builds), specializeEntryGraph shares Phase 1's mapImporter and
	// reuses precheckedEntryCP. When any dep is a cache miss (cold/partial
	// builds), specializeEntryGraph uses an isolated importer so Phase 1
	// builds every cache-miss dep in strict topological order with a single
	// consistent *types2.Package per import path.
	computeGraphActionIDs := func(list []*PackageFiles) map[string]string {
		ids := make(map[string]string, len(list))
		for _, pf := range list {
			var nativeDigests map[string][]byte
			if !pf.lazySources || pf.HasNativeFiles {
				nativeDigests = collectNativeFiles(pf.Dir)
			}
			ids[pf.ImportPath] = ComputeActionID(pf, targetFP, req.Opts.OptLevel, ids, nativeDigests)
		}
		return ids
	}
	actionIDs := computeGraphActionIDs(pkgs)
	allDepsCached := cache != nil && len(pkgs) > 0
	if allDepsCached {
		for _, pf := range pkgs[:len(pkgs)-1] {
			if !cache.HasHIR(actionIDs[pf.ImportPath]) {
				allDepsCached = false
				break
			}
		}
	}

	imp := newMapImporter(expStore, targetFP)
	var precheckedEntryCP *frontend.CheckedPackage
	if req.Opts.OptLevel > backend.OptO0 && !req.Opts.DebugInfo {
		specImp := imp
		if !allDepsCached {
			specImp = newMapImporter(expStore, targetFP)
		}
		newPkgs, checkedEntry := specializeEntryGraph(loader, pkgs, req.Target, targetFP, specImp)
		if checkedEntry == nil {
			// Specialization rewrote entry package or pruned deps; recompute ActionIDs.
			pkgs = newPkgs
			actionIDs = computeGraphActionIDs(pkgs)
		} else if allDepsCached {
			precheckedEntryCP = checkedEntry
		}
	}
	tSpec := time.Now()

	stats := &BuildStats{TotalPackages: len(pkgs)}

	// Kick off runtime C compilation concurrently with Go package compilation.
	type rtRes struct {
		obj     string
		bcPaths []string
		err     error
	}
	isFreestandingEarly := req.Target != nil && (req.Target.IsWasm() || req.Target.Embedded)
	_, hasLTOLinkerEarly := req.Backend.(backend.LTOLinker)
	wantRuntimeLTO := req.Opts.EnableLTO && !isFreestandingEarly && hasLTOLinkerEarly && !req.CompileOnly && req.Opts.PGOGenDir == "" && req.Opts.Sanitizer == ""
	rtCh := make(chan rtRes, 1)
	if req.RuntimeC != "" && !req.CompileOnly {
		go func() {
			rtKey := fmt.Sprintf("%s|%s|%d|%v|%s", req.RuntimeC, targetFP, req.Opts.OptLevel, wantRuntimeLTO, req.Opts.Sanitizer)
			obj, bcs, rerr := req.Session.DoRuntime(rtKey, func() (string, []string, error) {
				if wantRuntimeLTO {
					bcs, coldArc, err := cache.GetOrCompileRuntimeThinLTO(req.RuntimeC, req.Target, targetFP, req.Opts.OptLevel, tmpDir)
					return coldArc, bcs, err
				}
				obj, err := cache.GetOrCompileRuntimeForTargetWithSanitizer(req.RuntimeC, req.Target, targetFP, req.Opts.OptLevel, req.Opts.Sanitizer, tmpDir)
				return obj, nil, err
			})
			rtCh <- rtRes{obj: obj, bcPaths: bcs, err: rerr}
		}()
	} else {
		rtCh <- rtRes{}
	}

	// Precompute binary export typeKeys and DAG structures in topological order
	// (read-only during parallel DAG run).
	typeKeys := computeTypeKeys(pkgs, targetFP)
	pkgByPath := make(map[string]*PackageFiles, len(pkgs))
	pkgIdxByPath := make(map[string]int, len(pkgs))
	dagNodes := make([]builddag.Node, len(pkgs))
	for idx, pf := range pkgs {
		pkgByPath[pf.ImportPath] = pf
		pkgIdxByPath[pf.ImportPath] = idx
		dagNodes[idx] = builddag.Node{ID: pf.ImportPath, Deps: pf.Imports}
	}

	type pkgBuildOut struct {
		objs             []string
		initSym          string
		mainSym          string
		mainIsCoro       bool
		hasEmbeddedEntry bool
		extraLinkFlags   []string
		cacheHit         bool
		pruned           bool
	}
	outs := make([]pkgBuildOut, len(pkgs))

	var apiWg sync.WaitGroup
	defer apiWg.Wait()
	var stateMu sync.RWMutex
	depHIRs := make(map[string]*hir.Package, len(pkgs))
	hirReaders := make(map[string]*hir.Reader, len(pkgs))
	checkedByPath := make(map[string]*frontend.CheckedPackage, 8)
	usedDepsByPath := make(map[string][]string, len(pkgs))
	hirOnceByPath := make(map[string]*sync.Once, len(pkgs))
	for _, pf := range pkgs {
		hirOnceByPath[pf.ImportPath] = &sync.Once{}
	}
	ensureHIR := func(impPath string) (*hir.Reader, bool) {
		stateMu.RLock()
		r := hirReaders[impPath]
		stateMu.RUnlock()
		if r != nil {
			return r, true
		}
		once := hirOnceByPath[impPath]
		if once == nil {
			return nil, false
		}
		once.Do(func() {
			aid := actionIDs[impPath]
			if lr, hit := req.Session.LookupHIR(aid); hit {
				stateMu.Lock()
				if hirReaders[impPath] == nil {
					if depHIRs != nil {
						depHIRs[impPath] = lr.Pkg
					}
					hirReaders[impPath] = lr
				}
				stateMu.Unlock()
				return
			}
			if blob, hit := cache.LookupHIRBlob(aid); hit {
				if lr, err := hir.Open(blob); err == nil {
					req.Session.StoreHIR(aid, blob)
					stateMu.Lock()
					if hirReaders[impPath] == nil {
						if depHIRs != nil {
							depHIRs[impPath] = lr.Pkg
						}
						hirReaders[impPath] = lr
					}
					stateMu.Unlock()
				}
			}
		})
		stateMu.RLock()
		r = hirReaders[impPath]
		stateMu.RUnlock()
		return r, r != nil
	}
	ensureAllHIR := func() {
		var wg sync.WaitGroup
		for _, pf := range pkgs {
			p := pf.ImportPath
			stateMu.RLock()
			loaded := hirReaders[p] != nil
			stateMu.RUnlock()
			if loaded {
				continue
			}
			wg.Add(1)
			go func(impPath string) {
				defer wg.Done()
				ensureHIR(impPath)
			}(p)
		}
		wg.Wait()
	}

	var entryPath string
	if len(pkgs) > 0 {
		entryPath = pkgs[len(pkgs)-1].ImportPath
	}

	phase1Workers := runtime.GOMAXPROCS(0)
	if v := strings.TrimSpace(os.Getenv("LLGO2_JOBS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < phase1Workers {
			phase1Workers = n
		}
	}
	if req.Session != nil && req.Session.Workers > 0 && req.Session.Workers < phase1Workers {
		phase1Workers = req.Session.Workers
	}
	if phase1Workers < 1 {
		phase1Workers = 1
	}

	// Phase 1: Parallel Frontend + Unified HIR DAG.
	// Cache-hit packages defer decoding .llgounified until actually needed
	// (either as a direct/referenced dep of a cache-miss package, or on a
	// reachability cache miss), eliminating ~90% of warm-build HIR I/O.
	hirErr := builddag.Run(context.Background(), dagNodes, phase1Workers, func(ctx context.Context, impPath string) error {
		pf := pkgByPath[impPath]
		aid := actionIDs[impPath]

		if cache.HasHIR(aid) {
			imp.registerLazy(pf, req.Target, computeAPIKey(pf, targetFP), typeKeys[impPath])
			return nil
		}

		var cp *frontend.CheckedPackage
		if impPath == entryPath && precheckedEntryCP != nil {
			cp = precheckedEntryCP
		} else {
			if err := pf.EnsureSources(); err != nil {
				return fmt.Errorf("package %s: %w", pf.ImportPath, err)
			}
			var err error
			cp, err = frontend.ParseAndCheck(frontend.Config{
				PkgPath:   pf.ImportPath,
				PkgDir:    pf.Dir,
				GoVersion: pf.GoVersion,
				Target:    req.Target,
				Importer:  imp,
			}, pf.Sources)
			if err != nil {
				return fmt.Errorf("package %s: %w", pf.ImportPath, err)
			}
		}
		// Publish the original cp into imp so every package in this build sees
		// strictly one *types2.Package pointer per import path. If cp instantiates
		// a cross-package generic whose dep was loaded via binary export, build a
		// private (hirCP, astSnap) pair solely for hir.BuildWithDepsAndAST.
		imp.putChecked(pf.ImportPath, cp)
		hirCP, astSnap := ensureGenericASTs(pf, cp, pkgs, typeKeys, targetFP, req.Target, expStore, imp)
		if expStore != nil {
			hasGenerics := pkgHasGenericDecls(cp)
			apiKey := ""
			var srcs []frontend.SourceFile
			if hasGenerics {
				apiKey = computeAPIKey(pf, targetFP)
				srcs = pf.Sources
			}
			tKey := typeKeys[pf.ImportPath]
			checkedPkg := cp.Pkg
			apiWg.Add(1)
			go func() {
				defer apiWg.Done()
				if hasGenerics {
					expStore.PutAPI(apiKey, srcs)
				}
				expStore.PutBinaryExport(tKey, checkedPkg)
			}()
		}

		// Lazily decode HIR only for packages directly imported or referenced by
		// cp.Info (Uses / Selections) — typically 2-6 packages instead of 95!
		needDeps := make(map[string]bool, len(pf.Imports)+8)
		for _, d := range pf.Imports {
			needDeps[d] = true
		}
		if hirCP != nil && hirCP.Info != nil {
			for _, obj := range hirCP.Info.Uses {
				if obj != nil && obj.Pkg() != nil && obj.Pkg().Path() != "" {
					needDeps[obj.Pkg().Path()] = true
				}
			}
			for _, sel := range hirCP.Info.Selections {
				if sel != nil && sel.Obj() != nil && sel.Obj().Pkg() != nil && sel.Obj().Pkg().Path() != "" {
					needDeps[sel.Obj().Pkg().Path()] = true
				}
			}
		}
		// Include packages in astSnap (transitive generic deps) and their callees
		// so monomorphized generic bodies resolve //go:linkname targets from depHIRSnap.
		for p, acp := range astSnap {
			needDeps[p] = true
			if acp != nil && acp.Info != nil {
				for _, obj := range acp.Info.Uses {
					if obj != nil && obj.Pkg() != nil && obj.Pkg().Path() != "" {
						needDeps[obj.Pkg().Path()] = true
					}
				}
				for _, sel := range acp.Info.Selections {
					if sel != nil && sel.Obj() != nil && sel.Obj().Pkg() != nil && sel.Obj().Pkg().Path() != "" {
						needDeps[sel.Obj().Pkg().Path()] = true
					}
				}
			}
		}
		var depWg sync.WaitGroup
		for p := range needDeps {
			if p == impPath || pkgByPath[p] == nil {
				continue
			}
			depWg.Add(1)
			go func(dp string) {
				defer depWg.Done()
				ensureHIR(dp)
			}(p)
		}
		depWg.Wait()

		stateMu.RLock()
		depHIRSnap := make(map[string]*hir.Package, len(depHIRs))
		for k, v := range depHIRs {
			depHIRSnap[k] = v
		}
		stateMu.RUnlock()

		// Record lightweight direct+used dep paths for warm inline scoping so
		// non-asm packages do not need to retain CheckedPackage ASTs past Phase 1.
		usedDeps := make([]string, 0, len(needDeps))
		for dp := range needDeps {
			usedDeps = append(usedDeps, dp)
		}
		if pf.HasAsmFiles() {
			_ = pf.EnsureAsmFiles()
		}
		pf.ReleaseSources()

		hirPkg := hir.BuildWithDepsAndAST(hirCP, depHIRSnap, astSnap)
		if pf.HasAsmFiles() {
			if asmGlobals := extractAsmGlobalDefs(hirPkg.Path, pf.AsmFiles); len(asmGlobals) > 0 {
				for gi := range hirPkg.Globals {
					g := &hirPkg.Globals[gi]
					if !g.Extern && len(g.InitBytes) == 0 && asmGlobals[hirPkg.Str(g.Sym)] {
						g.Extern = true
					}
				}
			}
		}
		hirPkg.ActionID = aid
		hirBlob, err := hir.Encode(hirPkg)
		if err != nil {
			return err
		}
		// Release the in-memory unencoded *hir.Package (with full Bodies) right
		// away; downstream packages only need Section 0/1/2 metadata from reader.Pkg.
		hirPkg = nil
		if req.Session != nil {
			req.Session.StoreHIR(aid, hirBlob)
		}
		if cache != nil {
			aidCopy := aid
			blobCopy := hirBlob
			apiWg.Add(1)
			go func() {
				defer apiWg.Done()
				_ = cache.StoreHIR(aidCopy, blobCopy)
			}()
		}
		reader, err := hir.Open(hirBlob)
		if err != nil {
			return err
		}
		stateMu.Lock()
		depHIRs[pf.ImportPath] = reader.Pkg
		hirReaders[pf.ImportPath] = reader
		usedDepsByPath[pf.ImportPath] = usedDeps
		if pf.HasAsmFiles() {
			checkedByPath[pf.ImportPath] = cp
		}
		stateMu.Unlock()
		return nil
	})
	if hirErr != nil {
		return stats, hirErr
	}
	stateMu.Lock()
	depHIRs = nil // Only needed during Phase 1 HIR construction.
	stateMu.Unlock()
	imp.clearASTs() // Release all retained generic ASTs before Phase 2/3.
	// Release raw Go source text for all non-asm packages immediately after Phase 1
	// (caching Darwin framework pragmas first so Phase 3 never needs pf.Sources).
	for _, pf := range pkgs {
		if pf == nil || pf.HasAsmFiles() {
			continue
		}
		if req.Target != nil && req.Target.GOOS == "darwin" && len(pf.DarwinFrameworks) == 0 && len(pf.Sources) > 0 {
			pf.DarwinFrameworks = extractDarwinFrameworks(pf.Sources)
		}
		pf.Sources = nil
	}
	isFreestandingTarget := req.Target != nil && (req.Target.IsWasm() || req.Target.Embedded)
	ltoLinker, hasLTOLinker := req.Backend.(backend.LTOLinker)
	useLTO := req.Opts.EnableLTO && !isFreestandingTarget && hasLTOLinker && !req.CompileOnly && req.Opts.Sanitizer == ""
	if req.GOROOT != "" && !req.forceRuntime && pkgByPath["runtime"] == nil && !isFreestandingTarget {
		for _, pf := range pkgs {
			if r, ok := ensureHIR(pf.ImportPath); ok && hirUsesRuntimeBuiltins(r) {
				apiWg.Wait()
				req2 := req
				req2.forceRuntime = true
				return BuildModule(req2)
			}
		}
	}
	tHIR := time.Now()
	dumpSelfMemProf("p1_hir")

	// Phase 2: Closed-world reachability & pure-init / reflect method-table pruning!
	// Unreachable pure-init packages (such as `unicode` when only bytes.Buffer is used)
	// skip MIR + LLVM 22 codegen and linking completely.
	var reachRep *reach.Report
	var cachedPlan *cachedReachPlan
	pruneReflect := false
	needFieldTrack := req.FieldTrackSym != "" && HasGoExperiment("fieldtrack") && len(pkgs) > 0
	var ftReachRep *reach.Report
	bkKeySuffix := ""
	if ck, ok := req.Backend.(backend.CacheKeyer); ok {
		if bkKey := ck.BackendCacheKey(req.Target); bkKey != "" && bkKey != "llvm" {
			bkKeySuffix = "_bk_" + bkKey
		}
	}
	pgoKeySuffix := ""
	if req.Opts.PGOGenDir != "" {
		ph := sha256.Sum256([]byte("gen:" + req.Opts.PGOGenDir))
		pgoKeySuffix = "_pgogen_" + hex.EncodeToString(ph[:4])
	} else if req.Opts.PGOProfile != "" {
		ph := sha256.New()
		ph.Write([]byte("use:" + req.Opts.PGOProfile))
		if data, rerr := os.ReadFile(req.Opts.PGOProfile); rerr == nil {
			ph.Write(data)
		}
		pgoKeySuffix = "_pgouse_" + hex.EncodeToString(ph.Sum(nil)[:6])
	}
	if req.Opts.Sanitizer != "" {
		pgoKeySuffix += "_san_" + req.Opts.Sanitizer
	}
	if req.Opts.ForceLineTables {
		pgoKeySuffix += "_lt1"
	} else if req.Opts.DisableLineTables {
		pgoKeySuffix += "_lt0"
	}
	wantOptReach := req.Opts.OptLevel > backend.OptO0 && !req.Opts.DebugInfo && len(pkgs) > 0
	var reachCacheKey string

	isWasiSharedOK := req.Target != nil && req.Target.IsWasm() && req.Target.WasmProvider == "wasi"
	sharedStd := ((req.Session != nil && req.Session.SharedStdlibCache) || os.Getenv("LLGO2_SHARED_STD_CACHE") == "1") &&
		(!isFreestandingTarget || isWasiSharedOK) && !useLTO && !req.Opts.DebugInfo && req.Opts.Sanitizer == "" && !req.Opts.DisableLineTables && !req.Opts.ForceLineTables &&
		req.Target != nil && (req.Target.GOOS == "darwin" || req.Target.GOOS == "linux" || req.Target.GOOS == "windows" || isWasiSharedOK)

	var asmRefs map[string][]string
	if (wantOptReach || needFieldTrack) && len(pkgs) > 0 {
		knownPkgs := make(map[string]bool, len(pkgs))
		for _, pf := range pkgs {
			knownPkgs[pf.ImportPath] = true
		}
		asmRefs = make(map[string][]string)
		for _, pf := range pkgs {
			// reflect's Plan 9 .s files (makeFuncStub/methodValueCall) are skipped
			// by plan9asm_bridge.go and replaced by rt_reflectcall.c; excluding
			// reflect from asmKeepAll lets reachability prune unused StructOf/FuncOf/etc.
			if !pf.HasAsmFiles() || pf.ImportPath == "reflect" {
				continue
			}
			_ = pf.EnsureAsmFiles()
			if len(pf.AsmFiles) == 0 {
				continue
			}
			srcs := make([]string, 0, len(pf.AsmFiles))
			hasRealAsm := false
			for _, af := range pf.AsmFiles {
				srcs = append(srcs, af.Src)
				if !hasRealAsm && asmSrcHasDirectives(af.Src) {
					hasRealAsm = true
				}
			}
			if !hasRealAsm {
				continue
			}
			asmRefs[pf.ImportPath] = reach.ExtractAsmPkgRefs(srcs, knownPkgs)
		}

		// Warm-build fast path: look up cached whole-program reachability plan
		// keyed by dependency ActionIDs + entry package's interprocedural ref graph.
		if wantOptReach && !needFieldTrack && len(req.StringOverrides) == 0 && pgoKeySuffix == "" && cache != nil {
			if entryR, ok := ensureHIR(entryPath); ok {
				reachCacheKey = computeReachCacheKey(targetFP, uint8(req.Opts.OptLevel), sharedStd, pkgs, actionIDs, entryPath, entryR, asmRefs)
				raw, hit := req.Session.LookupReach(reachCacheKey)
				if !hit {
					raw, hit = cache.LookupReach(reachCacheKey)
					if hit {
						req.Session.StoreReach(reachCacheKey, raw)
					}
				}
				if hit {
					if plan, decOK := decodeReachPlan(raw); decOK && len(plan.pkgs) == len(pkgs) {
						// Verify every reachable non-entry package has cached .o shard(s) on disk;
						// otherwise fall back to full reach.Analyze so keepFuncs is exact.
						allNonEntryCached := true
						for _, pf := range pkgs {
							if pf.ImportPath == entryPath {
								continue
							}
							m, has := plan.pkgs[pf.ImportPath]
							if !has {
								allNonEntryCached = false
								break
							}
							if !m.reachable {
								continue
							}
							okKey := actionIDs[pf.ImportPath] + m.objKeySuffix
							if !isFreestandingTarget && plan.maySuspendFP != "" {
								okKey += "_ms_" + plan.maySuspendFP
							}
							if req.Opts.FloatToUint32Sat {
								okKey += "_f2u"
							}
							if req.Opts.GOROOTMinor > 0 && req.Opts.GOROOTMinor != 27 {
								okKey += fmt.Sprintf("_g%d", req.Opts.GOROOTMinor)
							}
							if preCgoHasCCallback || plan.hasCCallback {
								okKey += "_cf1"
							}
							if useLTO {
								okKey += "_lto"
							}
							if bkKeySuffix != "" {
								okKey += bkKeySuffix
							}
							if _, ohit := cache.LookupObjs(okKey); !ohit {
								allNonEntryCached = false
								break
							}
						}
						if allNonEntryCached {
							cachedPlan = plan
							pruneReflect = plan.pruneReflect
						}
					}
				}
			}
		}

		if cachedPlan == nil {
			ensureAllHIR()
			var reachOpts reach.Options
			if sharedStd {
				keepStd := make(map[string]bool, len(pkgs))
				for _, pf := range pkgs {
					if pf.IsStd && req.ExtraPkgs[pf.ImportPath] == nil && pf.ImportPath != "runtime" && !strings.HasPrefix(pf.ImportPath, "internal/runtime/") {
						keepStd[pf.ImportPath] = true
					}
				}
				reachOpts.KeepAllSafeStd = keepStd
			}
			rep := reach.AnalyzeWithOptions(entryPath, hirReaders, asmRefs, reachOpts)
			if wantOptReach {
				reachRep = rep
				pruneReflect = !reachRep.NeedsAllMethodTables()
			}
			if needFieldTrack {
				ftReachRep = rep
			}
		}
	} else {
		ensureAllHIR()
	}

	var maySuspendIdx *coro.MaySuspendIndex
	var maySuspendFP string
	if !isFreestandingTarget {
		if cachedPlan != nil {
			maySuspendFP = cachedPlan.maySuspendFP
		} else {
			maySuspendIdx = coro.BuildMaySuspendIndex(hirReaders, reachRep, compilerBinarySalt(), coroDebugWriter("LLGO2_DEBUG_MAYSUSPEND"))
			maySuspendFP = maySuspendIdx.Fingerprint
		}
	}
	isSharedStdPkg := func(pf *PackageFiles) bool {
		return sharedStd && pf != nil && pf.IsStd && req.ExtraPkgs[pf.ImportPath] == nil &&
			pf.ImportPath != "runtime" && !strings.HasPrefix(pf.ImportPath, "internal/runtime/")
	}
	var ifaceEscFP map[string]string
	if req.Opts.OptLevel >= backend.OptO2 && !req.Opts.DebugInfo && cachedPlan == nil && reachRep != nil {
		ifaceEscFP = computeExportedIfaceFP(pkgs, hirReaders, reachRep, actionIDs)
		if sharedStd && len(ifaceEscFP) > 0 {
			for _, pf := range pkgs {
				if isSharedStdPkg(pf) {
					delete(ifaceEscFP, pf.ImportPath)
				}
			}
		}
	}

	var nonLTOWPDTargets map[string][]string
	if !useLTO && !isFreestandingTarget && req.Opts.OptLevel >= backend.OptO2 && req.Opts.OptLevel <= backend.OptO3 &&
		!req.Opts.DebugInfo && req.Opts.Sanitizer == "" && reachRep != nil && !reachRep.ReachablePkgs["plugin"] {
		rawWPD := collectWholeProgramDevirtTargets(hirReaders, reachRep)
		if len(rawWPD) > 0 {
			// In non-LTO builds, only allow guarded WPD targets whose symbols are guaranteed
			// emitted in some reachable package's object file (in ReachableFuncs with a body).
			emittedSyms := make(map[string]bool, 4096)
			for impPath, r := range hirReaders {
				if r == nil || r.Pkg == nil || !reachRep.ReachablePkgs[impPath] {
					continue
				}
				kf := reachRep.ReachableFuncs[impPath]
				pkg := r.Pkg
				for i := range pkg.Funcs {
					fs := &pkg.Funcs[i]
					if (fs.Flags&hir.FlagHasBody) == 0 || (kf != nil && !kf[fs.ID]) {
						continue
					}
					if sym := pkg.Str(fs.Sym); sym != "" {
						emittedSyms[sym] = true
					}
				}
			}
			nonLTOWPDTargets = make(map[string][]string, len(rawWPD))
			for k, tgts := range rawWPD {
				allOK := true
				for _, sym := range tgts {
					if !emittedSyms[sym] {
						allOK = false
						break
					}
				}
				if allOK {
					nonLTOWPDTargets[k] = tgts
				}
			}
		}
	}

	// Resolve optional -ldflags (-X / -k fieldtrack).
	var strOverrides map[string]string
	if len(req.StringOverrides) > 0 || needFieldTrack {
		ensureAllHIR()
		strOverrides = make(map[string]string, len(req.StringOverrides)+1)
		for k, v := range req.StringOverrides {
			strOverrides[k] = v
		}
		if needFieldTrack {
			strOverrides[req.FieldTrackSym] = collectFieldTrack(hirReaders, ftReachRep)
		}
	}
	pkgStrOverrides := make(map[string][]pkgStringOverride)
	if len(strOverrides) > 0 {
		for impPath, r := range hirReaders {
			if r == nil || r.Pkg == nil {
				continue
			}
			if ovs := resolvePkgStringOverrides(r.Pkg, strOverrides); len(ovs) > 0 {
				pkgStrOverrides[impPath] = ovs
			}
		}
	}

	// Compute exact whole-program HasCCallback fact from resolved HIR (or cached
	// reach plan). When false, normal programs pay LITERAL ZERO C-fence overhead
	// across cgo, lower_cfence, and link-time archive scanning.
	var hirHasCCallback bool
	if cachedPlan != nil {
		hirHasCCallback = cachedPlan.hasCCallback
	} else {
		hirHasCCallback = graphHasHIRCCallback(pkgs, hirReaders, reachRep)
	}
	hasCCallback := preCgoHasCCallback || hirHasCCallback
	if hasCCallback && !preCgoHasCCallback && len(cgoReqsByPath) > 0 {
		// Rare soundness fallback: a cross-package named func type passed to a
		// C linkname was only resolved in HIR; re-emit fenced CGo objects so
		// CGo calls in sibling packages are also protected.
		for impPath, creq := range cgoReqsByPath {
			creq.EnableFence = true
			cres, cerr := cgo.Process(creq)
			if cerr != nil {
				return stats, fmt.Errorf("package %s: %w", impPath, cerr)
			}
			cgoObjsByPath[impPath] = cres.ObjFiles
		}
	}

	// Precompute reachable package init order in Go 1.21+ lexical ready order
	// (runtime and its dependencies first, then Kahn's topological sort breaking
	// ties by lexicographically smallest import path) before Phase 3 so the entry
	// `main` package can embed C `main(argc, argv)` directly into main.o.
	var allInitSyms []string
	if cachedPlan != nil {
		allInitSyms = cachedPlan.allInitSyms
	} else {
		initOrderPkgs := lexicalReadyPackageOrder(pkgs)
		allInitSyms = make([]string, 0, len(initOrderPkgs)+1)
		if hirReaders["internal/cpu"] != nil && (reachRep == nil || reachRep.ReachablePkgs["internal/cpu"]) {
			// Initialize hardware CPU feature flags (SHA2/AES/CRC32/AVX2/etc.) BEFORE
			// any stdlib package init runs (matching Go runtime.cpuinit).
			allInitSyms = append(allInitSyms, "internal/cpu.__llgo2_init")
		}
		for _, pf := range initOrderPkgs {
			if reachRep != nil && !reachRep.ReachablePkgs[pf.ImportPath] {
				continue
			}
			r := hirReaders[pf.ImportPath]
			hasOv := len(pkgStrOverrides[pf.ImportPath]) > 0
			if r != nil && r.Pkg != nil && ((r.Pkg.HasInit && (reachRep == nil || reachRep.ReachableInits[pf.ImportPath])) || hasOv) {
				allInitSyms = append(allInitSyms, r.Pkg.Path+".init")
			}
		}
		if reachCacheKey != "" && reachRep != nil && cache != nil {
			plan := buildReachPlanFromReport(pkgs, hirReaders, reachRep, pruneReflect, hirHasCCallback, maySuspendIdx, ifaceEscFP, allInitSyms, entryPath)
			enc := encodeReachPlan(plan)
			req.Session.StoreReach(reachCacheKey, enc)
			_ = cache.StoreReach(reachCacheKey, enc)
		}
	}

	// Precompute deterministic objKeys + fast cache lookup BEFORE building the
	// cross-package inline index, so warm builds with 99% cache hits only scan
	// packages imported by actual cache-miss packages (inspired by llgo #3220).
	objKeysByPath := make(map[string]string, len(pkgs))
	cachedObjByPath := make(map[string][]string, len(pkgs))
	var missPaths []string
	var runtimeInitFlags uint8
	if cachedPlan != nil {
		runtimeInitFlags = cachedPlan.runtimeInitFlags
	} else if reachRep != nil {
		runtimeInitFlags = reachRep.RuntimeInitFlags()
	}
	isLibraryBuild := req.BuildMode == "c-archive" || req.BuildMode == "c-shared"
	var mainInitHash string
	{
		ih := sha256.New()
		ih.Write([]byte{runtimeInitFlags})
		if isLibraryBuild {
			ih.Write([]byte("lib\x00"))
		}
		for _, sym := range allInitSyms {
			ih.Write([]byte(sym))
			ih.Write([]byte{0})
		}
		mainInitHash = hex.EncodeToString(ih.Sum(nil)[:6])
	}
	var codegenNodes []builddag.Node
	pkgWeight := make(map[string]int, len(pkgs))
	for idx, pf := range pkgs {
		if cachedPlan != nil {
			m := cachedPlan.pkgs[pf.ImportPath]
			if !m.reachable {
				outs[idx].pruned = true
				continue
			}
			objKey := actionIDs[pf.ImportPath] + m.objKeySuffix
			if m.pkgName == "main" {
				objKey += "_em_" + mainInitHash
			}
			if maySuspendFP != "" {
				objKey += "_ms_" + maySuspendFP
			}
			if req.Opts.FloatToUint32Sat {
				objKey += "_f2u"
			}
			if req.Opts.GOROOTMinor > 0 && req.Opts.GOROOTMinor != 27 {
				objKey += fmt.Sprintf("_g%d", req.Opts.GOROOTMinor)
			}
			if hasCCallback {
				objKey += "_cf1"
			}
			if useLTO {
				objKey += "_lto"
			}
			if pgoKeySuffix != "" {
				objKey += pgoKeySuffix
			}
			if bkKeySuffix != "" {
				objKey += bkKeySuffix
			}
			objKeysByPath[pf.ImportPath] = objKey
			if !(req.Opts.EmitIR && !pf.IsStd) {
				if cached, hit := cache.LookupObjs(objKey); hit {
					cachedObjByPath[pf.ImportPath] = cached
				} else {
					missPaths = append(missPaths, pf.ImportPath)
				}
			} else {
				missPaths = append(missPaths, pf.ImportPath)
			}
			pkgWeight[pf.ImportPath] = m.pkgWeight
			codegenNodes = append(codegenNodes, builddag.Node{ID: pf.ImportPath})
			continue
		}
		if reachRep != nil && !reachRep.ReachablePkgs[pf.ImportPath] {
			outs[idx].pruned = true
			continue
		}
		aid := actionIDs[pf.ImportPath]
		objKey := aid
		var keepFuncs map[hir.FuncID]bool
		if reachRep != nil {
			keepFuncs = reachRep.ReachableFuncs[pf.ImportPath]
			keepVTs := reachRep.ReachableVTables[pf.ImportPath]
			prunedInitStmts := reachRep.PrunedInitStmts[pf.ImportPath]
			objKey = aid + "_f" + hashReachKey(keepFuncs, keepVTs, prunedInitStmts, pruneReflect)
		} else if pruneReflect {
			objKey = aid + "_nr"
		}
		if msFP := maySuspendIdx.PkgFingerprint(pf.ImportPath); msFP != "" {
			objKey += "_ms_" + msFP
		}
		if ieFP := ifaceEscFP[pf.ImportPath]; ieFP != "" {
			objKey += "_ie_" + ieFP
		}
		r := hirReaders[pf.ImportPath]
		if r != nil && r.Pkg != nil && r.Pkg.Name == "main" {
			objKey += "_em_" + mainInitHash
		}
		if req.Opts.FloatToUint32Sat {
			objKey += "_f2u"
		}
		if req.Opts.GOROOTMinor > 0 && req.Opts.GOROOTMinor != 27 {
			objKey += fmt.Sprintf("_g%d", req.Opts.GOROOTMinor)
		}
		if ovs := pkgStrOverrides[pf.ImportPath]; len(ovs) > 0 {
			objKey += "_x_" + hashStringOverrides(ovs)
		}
		if hasCCallback {
			objKey += "_cf1"
		}
		if useLTO {
			objKey += "_lto"
		}
		if pgoKeySuffix != "" {
			objKey += pgoKeySuffix
		}
		if bkKeySuffix != "" {
			objKey += bkKeySuffix
		}
		objKeysByPath[pf.ImportPath] = objKey
		if !(req.Opts.EmitIR && !pf.IsStd) {
			if cached, hit := cache.LookupObjs(objKey); hit {
				cachedObjByPath[pf.ImportPath] = cached
			} else {
				missPaths = append(missPaths, pf.ImportPath)
			}
		} else {
			missPaths = append(missPaths, pf.ImportPath)
		}
		if keepFuncs != nil {
			pkgWeight[pf.ImportPath] = len(keepFuncs)
		} else if r != nil && r.Pkg != nil {
			pkgWeight[pf.ImportPath] = len(r.Pkg.Funcs)
		}
		codegenNodes = append(codegenNodes, builddag.Node{ID: pf.ImportPath})
	}
	// LPT descending schedule: launch heaviest packages (net/http, crypto/tls,
	// reflect, encoding/json) on t=0 so no giant straggler drags the tail!
	sort.SliceStable(codegenNodes, func(i, j int) bool {
		wi := pkgWeight[codegenNodes[i].ID]
		wj := pkgWeight[codegenNodes[j].ID]
		if wi != wj {
			return wi > wj
		}
		return codegenNodes[i].ID < codegenNodes[j].ID
	})

	var inlineIdx *crossPkgInlineIndex
	if req.Opts.OptLevel >= backend.OptO1 && !req.Opts.DebugInfo && len(missPaths) > 0 {
		// Scope inline index to packages directly referenced by cache-miss packages
		// (full reachable set on cold build, tiny subset on warm single-file edit).
		var scopePkgs map[string]bool
		if len(missPaths) < len(codegenNodes) {
			scopePkgs = make(map[string]bool, len(missPaths)*4)
			for _, p := range missPaths {
				scopePkgs[p] = true
				if pf := pkgByPath[p]; pf != nil {
					for _, dep := range pf.Imports {
						scopePkgs[dep] = true
					}
				}
				for _, dep := range usedDepsByPath[p] {
					scopePkgs[dep] = true
				}
			}
			// Expand 1 additional import hop at -O2/-O3 so thin stdlib/user wrappers
			// (e.g. sync.(*Mutex).Lock -> internal/sync.(*Mutex).Lock, strings ->
			// internal/bytealg) inline cleanly on warm incremental builds too.
			if req.Opts.OptLevel >= backend.OptO2 {
				hop1 := make([]string, 0, len(scopePkgs))
				for p := range scopePkgs {
					hop1 = append(hop1, p)
				}
				for _, p := range hop1 {
					if pf := pkgByPath[p]; pf != nil {
						for _, dep := range pf.Imports {
							scopePkgs[dep] = true
						}
					}
				}
			}
			// Lazily ensure HIR readers for the tiny scoped inline set.
			var iwg sync.WaitGroup
			for p := range scopePkgs {
				if pkgByPath[p] == nil {
					continue
				}
				iwg.Add(1)
				go func(sp string) {
					defer iwg.Done()
					ensureHIR(sp)
				}(p)
			}
			iwg.Wait()
		}
		inlineIdx = buildCrossPkgInlineIndex(hirReaders, actionIDs, reachRep, scopePkgs, int(req.Opts.OptLevel))
	}
	if !isFreestandingTarget && len(missPaths) > 0 && maySuspendIdx == nil {
		ensureAllHIR()
		msReach := reachRep
		if msReach == nil && cachedPlan != nil {
			var reachOpts reach.Options
			if sharedStd {
				keepStd := make(map[string]bool, len(pkgs))
				for _, pf := range pkgs {
					if pf.IsStd && req.ExtraPkgs[pf.ImportPath] == nil && pf.ImportPath != "runtime" && !strings.HasPrefix(pf.ImportPath, "internal/runtime/") {
						keepStd[pf.ImportPath] = true
					}
				}
				reachOpts.KeepAllSafeStd = keepStd
			}
			msReach = reach.AnalyzeWithOptions(entryPath, hirReaders, asmRefs, reachOpts)
		}
		maySuspendIdx = coro.BuildMaySuspendIndex(hirReaders, msReach, compilerBinarySalt(), coroDebugWriter("LLGO2_DEBUG_MAYSUSPEND"))
	}

	// Release Phase-1 ASTs / types2.Info for all packages that do not need Plan 9
	// assembly translation in Phase 3, keeping peak memory bounded during codegen.
	// Release CheckedPackages and importer state for any package that doesn't need
	// uncached Plan 9 assembly translation in Phase 3, keeping peak memory bounded.
	var asmCheckedMu sync.Mutex
	remainingAsmPkgs := 0
	for _, n := range codegenNodes {
		pf := pkgByPath[n.ID]
		needUncachedAsm := false
		if pf != nil && pf.HasAsmFiles() {
			asmKey := actionIDs[n.ID] + pgoKeySuffix
			if cache == nil || len(cache.LookupAsm(asmKey)) == 0 {
				needUncachedAsm = true
			}
		}
		if needUncachedAsm {
			remainingAsmPkgs++
		} else {
			delete(checkedByPath, n.ID)
			if pf != nil {
				if req.Target != nil && req.Target.GOOS == "darwin" && len(pf.DarwinFrameworks) == 0 && len(pf.Sources) > 0 {
					pf.DarwinFrameworks = extractDarwinFrameworks(pf.Sources)
				}
				pf.Sources = nil
			}
		}
	}
	if remainingAsmPkgs == 0 {
		checkedByPath = nil
		imp = nil
	}

	tReach := time.Now()
	dumpSelfMemProf("p2_reach")
	cgWorkers := runtime.GOMAXPROCS(0)
	if v := strings.TrimSpace(os.Getenv("LLGO2_JOBS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < cgWorkers {
			cgWorkers = n
		}
	}
	if cgWorkers > 12 {
		cgWorkers = 12 // Avoid trapping giant LLVM -O2 units on slower efficiency cores.
	}
	llvmSemCap := cgWorkers
	if llvmSemCap < 1 {
		llvmSemCap = 1
	}
	llvmSem := make(chan struct{}, llvmSemCap)
	mirSem := make(chan struct{}, llvmSemCap)
	if req.Session != nil && req.Session.Sem != nil {
		llvmSem = req.Session.Sem
		if req.Session.MIRSem != nil {
			mirSem = req.Session.MIRSem
		}
		if req.Session.Workers > 0 && req.Session.Workers < cgWorkers {
			cgWorkers = req.Session.Workers
		}
	}
	cgErr := builddag.Run(context.Background(), codegenNodes, cgWorkers, func(ctx context.Context, impPath string) error {
		idx := pkgIdxByPath[impPath]
		pf := pkgByPath[impPath]
		aid := actionIDs[impPath]
		var keepFuncs map[hir.FuncID]bool
		var keepVTs map[int]bool
		var prunedInitStmts map[int]bool
		var isMainPkg bool
		var pkgPath string
		var wantInit bool
		var reader *hir.Reader
		if cachedPlan != nil {
			m := cachedPlan.pkgs[impPath]
			isMainPkg = m.pkgName == "main"
			pkgPath = m.pkgPath
			wantInit = (m.hasInit && m.reachableInit) || len(pkgStrOverrides[impPath]) > 0
			if impPath == entryPath {
				reader, _ = ensureHIR(impPath)
				keepFuncs = cachedPlan.entryKeepFuncs
				if keepFuncs == nil {
					keepFuncs = map[hir.FuncID]bool{}
				}
				keepVTs = cachedPlan.entryKeepVTs
				if keepVTs == nil {
					keepVTs = map[int]bool{}
				}
				prunedInitStmts = cachedPlan.entryPrunedInit
			}
		} else {
			if reachRep != nil {
				keepFuncs = reachRep.ReachableFuncs[impPath]
				if keepFuncs == nil {
					keepFuncs = map[hir.FuncID]bool{}
				}
				keepVTs = reachRep.ReachableVTables[impPath]
				if keepVTs == nil {
					keepVTs = map[int]bool{}
				}
				prunedInitStmts = reachRep.PrunedInitStmts[impPath]
			}
			reader = hirReaders[impPath]
			isMainPkg = reader.Pkg.Name == "main"
			pkgPath = reader.Pkg.Path
			wantInit = (reader.Pkg.HasInit && (reachRep == nil || reachRep.ReachableInits[impPath])) || len(pkgStrOverrides[impPath]) > 0
		}
		objKey := objKeysByPath[impPath]
		var out pkgBuildOut
		if wantInit {
			out.initSym = pkgPath + ".init"
		}

		// Fast path: cached .o hit!
		compilePkgAsm := func() ([]string, error) {
			if !pf.HasAsmFiles() {
				return nil, nil
			}
			asmKey := aid + pgoKeySuffix
			if cachedAsm := cache.LookupAsm(asmKey); len(cachedAsm) > 0 {
				return cachedAsm, nil
			}
			if err := pf.EnsureSources(); err != nil {
				return nil, fmt.Errorf("package %s: %w", pf.ImportPath, err)
			}
			llComp, ok := req.Backend.(backend.LLCompiler)
			if !ok {
				return nil, fmt.Errorf("package %s: backend does not support compiling Plan 9 assembly (.ll)", pf.ImportPath)
			}
			asmCheckedMu.Lock()
			cp := checkedByPath[impPath]
			curImp := imp
			asmCheckedMu.Unlock()
			if cp == nil {
				var perr error
				cp, perr = frontend.ParseAndCheck(frontend.Config{
					PkgPath:   pf.ImportPath,
					PkgDir:    pf.Dir,
					GoVersion: pf.GoVersion,
					Target:    req.Target,
					Importer:  curImp,
				}, pf.Sources)
				if perr != nil {
					return nil, fmt.Errorf("package %s: %w", pf.ImportPath, perr)
				}
			}
			pkgSnap := curImp.snapshotPkgs()
			var asmObjBytes [][]byte
			var uncachedPaths []string
			opts := req.Opts
			opts.EmitObject = true
			for aIdx, af := range pf.AsmFiles {
				irText, err := plan9asm.TranslatePackageAsm(pkgPath, cp, pkgSnap, pf.Sources, af.Name, []byte(af.Src))
				if err != nil {
					return nil, fmt.Errorf("package %s: %w", pf.ImportPath, err)
				}
				if irText == "" {
					continue
				}
				asmRes, err := llComp.CompileLL(irText, opts)
				if err != nil {
					return nil, fmt.Errorf("package %s: compile asm %s: %w", pf.ImportPath, filepath.Base(af.Name), err)
				}
				if cache != nil {
					asmObjBytes = append(asmObjBytes, asmRes.Object)
				} else {
					ap := filepath.Join(tmpDir, fmt.Sprintf("pkg_%d_asm_%d.o", idx, aIdx))
					if err := os.WriteFile(ap, asmRes.Object, 0o644); err != nil {
						return nil, err
					}
					uncachedPaths = append(uncachedPaths, ap)
				}
			}
			asmCheckedMu.Lock()
			delete(checkedByPath, impPath)
			remainingAsmPkgs--
			if remainingAsmPkgs <= 0 {
				checkedByPath = nil
				imp = nil
			}
			asmCheckedMu.Unlock()
			if req.Target != nil && req.Target.GOOS == "darwin" && len(pf.DarwinFrameworks) == 0 && len(pf.Sources) > 0 {
				pf.DarwinFrameworks = extractDarwinFrameworks(pf.Sources)
			}
			pf.Sources = nil
			if cache != nil && len(asmObjBytes) > 0 {
				return cache.StoreAsm(asmKey, asmObjBytes)
			}
			return uncachedPaths, nil
		}

		if cachedObjs, hit := cachedObjByPath[impPath]; hit {
			asmObjs, err := compilePkgAsm()
			if err != nil {
				return err
			}
			out.cacheHit = true
			if embedNativePCLN && !useLTO && req.Target != nil && !req.Target.Embedded && (req.Target.GOOS == "darwin" || req.Target.GOOS == "linux" || req.Target.GOOS == "windows") {
				for _, co := range cachedObjs {
					if pclnObj, replaces, perr := obj.EnsurePCLNObj(co, req.Target.GOOS, req.Target.GOARCH, req.Target.Triple, tmpDir); perr == nil && pclnObj != "" {
						if replaces {
							out.objs = append(out.objs, pclnObj)
						} else {
							out.objs = append(out.objs, co, pclnObj)
						}
					} else {
						out.objs = append(out.objs, co)
					}
				}
			} else {
				out.objs = append(out.objs, cachedObjs...)
			}
			out.objs = append(out.objs, asmObjs...)
			if isMainPkg {
				out.mainSym = pkgPath + ".main"
				out.hasEmbeddedEntry = true
			}
			out.objs = append(out.objs, cgoObjsByPath[pf.ImportPath]...)
			out.extraLinkFlags = append(out.extraLinkFlags, cgoFlagsByPath[pf.ImportPath]...)
			if req.Target.GOOS == "darwin" {
				if len(pf.DarwinFrameworks) > 0 {
					out.extraLinkFlags = append(out.extraLinkFlags, pf.DarwinFrameworks...)
				} else if len(pf.Sources) > 0 {
					out.extraLinkFlags = append(out.extraLinkFlags, extractDarwinFrameworks(pf.Sources)...)
				}
			}
			outs[idx] = out
			return nil
		}

		var objPaths []string
		var mainEntrySym string
		var mainEntryIsCoro bool
		compileAndStoreGoObj := func() ([]string, error) {
			if cache != nil && !(req.Opts.EmitIR && !pf.IsStd) {
				if cached, hit := cache.LookupObjs(objKey); hit {
					return cached, nil
				}
			}
			tPkgStart := time.Now()
			// Cache miss: MIR -> passes -> LLVM 22 object emission (ONLY reachable functions)!
			// Gate MIR construction + sharding with mirSem (released before acquiring llvmSem
			// so concurrent BuildModule calls in a BuildSession stay within memory budgets
			// without nesting semaphores).
			mirSem <- struct{}{}
			extra := unitBuildExtra{
				stringOverrides:            pkgStrOverrides[impPath],
				disableExportedIfaceEscape: isSharedStdPkg(pf),
				hasCCallback:               hasCCallback,
			}
			if maySuspendIdx != nil {
				extra.maySuspendExt = maySuspendIdx.Ext
			}
			unit, uerr := buildBackendUnit(reader, req.Target, false, int(req.Opts.OptLevel), pruneReflect, keepFuncs, keepVTs, prunedInitStmts, inlineIdx, extra)
			if uerr != nil {
				<-mirSem
				return nil, uerr
			}
			tPkgMIR := time.Now()
			if isMainPkg {
				unit.InitSyms = allInitSyms
				unit.RuntimeInitFlags = runtimeInitFlags
				if isLibraryBuild {
					unit.EntryMain = "__llgo2_lib_init"
					unit.EntryMainIsCoro = false
				} else {
					if unit.EntryMain == "" {
						unit.EntryMain = reader.Pkg.Path + ".main"
					}
					if unit.EntryMainIsCoro && !strings.HasSuffix(unit.EntryMain, "$gspawn") && !strings.HasSuffix(unit.EntryMain, "$spawn") {
						unit.EntryMain = reader.Pkg.Path + ".main$spawn"
					}
				}
				mainEntrySym = unit.EntryMain
				mainEntryIsCoro = unit.EntryMainIsCoro
			}
			opts := req.Opts
			if useLTO {
				opts.EmitObject = false
				opts.EmitBitcode = true
			} else {
				opts.EmitObject = true
				if len(nonLTOWPDTargets) > 0 && !isSharedStdPkg(pf) {
					opts.WPDTargets = nonLTOWPDTargets
				}
			}
			if isFreestandingTarget {
				opts.FunctionSections = true
			}
			var shards []*backend.Unit
			if !useLTO && !isMainPkg && !isFreestandingTarget && req.Opts.OptLevel >= backend.OptO1 && req.Opts.OptLevel <= backend.OptO3 {
				shards = backend.ShardUnit(unit)
			} else {
				shards = []*backend.Unit{unit}
			}
			numFuncs := len(unit.Funcs)
			unit = nil
			<-mirSem

			objBlobs := make([][]byte, len(shards))
			pclnBlobs := make([][]byte, len(shards))
			if len(shards) == 1 {
				llvmSem <- struct{}{}
				res, cerr := req.Backend.CompileUnit(shards[0], opts)
				<-llvmSem
				if cerr != nil {
					return nil, fmt.Errorf("codegen %s: %w", pf.ImportPath, cerr)
				}
				if useLTO {
					objBlobs[0] = res.Bitcode
				} else {
					objBlobs[0] = res.Object
					pclnBlobs[0] = res.PCLN
				}
			} else {
				shardErrs := make([]error, len(shards))
				var swg sync.WaitGroup
				for si := 1; si < len(shards); si++ {
					swg.Add(1)
					go func(sIdx int) {
						defer swg.Done()
						llvmSem <- struct{}{}
						sres, serr := req.Backend.CompileUnit(shards[sIdx], opts)
						<-llvmSem
						if serr != nil {
							shardErrs[sIdx] = serr
							return
						}
						objBlobs[sIdx] = sres.Object
						pclnBlobs[sIdx] = sres.PCLN
					}(si)
				}
				llvmSem <- struct{}{}
				s0res, s0err := req.Backend.CompileUnit(shards[0], opts)
				<-llvmSem
				if s0err != nil {
					shardErrs[0] = s0err
				} else {
					objBlobs[0] = s0res.Object
					pclnBlobs[0] = s0res.PCLN
				}
				swg.Wait()
				for si, serr := range shardErrs {
					if serr != nil {
						return nil, fmt.Errorf("codegen %s (shard %d): %w", pf.ImportPath, si, serr)
					}
				}
			}
			if profDetail && time.Since(tPkgStart) >= 30*time.Millisecond {
				fmt.Fprintf(os.Stderr, "  [cg] %-32s total=%4dms mir=%3dms llvm=%4dms funcs=%d shards=%d\n",
					pf.ImportPath, time.Since(tPkgStart).Milliseconds(), tPkgMIR.Sub(tPkgStart).Milliseconds(),
					time.Since(tPkgMIR).Milliseconds(), numFuncs, len(shards))
			}

			var paths []string
			if cache != nil {
				var serr error
				paths, serr = cache.StoreObjs(objKey, objBlobs)
				if serr != nil {
					return nil, serr
				}
			} else {
				ext := ".o"
				if useLTO {
					ext = ".bc"
				}
				paths = make([]string, len(objBlobs))
				for si, blob := range objBlobs {
					var op string
					if len(objBlobs) == 1 {
						op = filepath.Join(tmpDir, fmt.Sprintf("pkg_%d%s", idx, ext))
					} else {
						op = filepath.Join(tmpDir, fmt.Sprintf("pkg_%d_s%d%s", idx, si, ext))
					}
					if werr := os.WriteFile(op, blob, 0o644); werr != nil {
						return nil, werr
					}
					paths[si] = op
				}
			}
			if !useLTO {
				for si, pb := range pclnBlobs {
					if len(pb) > 0 && si < len(paths) && paths[si] != "" {
						_ = fsutil.WriteAtomic(paths[si]+".pcln", pb)
					}
				}
			}
			return paths, nil
		}

		if isMainPkg {
			out.hasEmbeddedEntry = true
		}
		var objErr error
		if req.Session != nil && cache != nil && !isMainPkg && !(req.Opts.EmitIR && !pf.IsStd) {
			objPaths, objErr = req.Session.DoObj(objKey, compileAndStoreGoObj)
		} else {
			objPaths, objErr = compileAndStoreGoObj()
		}
		if objErr != nil {
			return objErr
		}

		// Compile real Plan 9 assembly (.s) files after Go objects are produced.
		asmObjs, err := compilePkgAsm()
		if err != nil {
			return err
		}
		if embedNativePCLN && !useLTO && req.Target != nil && !req.Target.Embedded && (req.Target.GOOS == "darwin" || req.Target.GOOS == "linux" || req.Target.GOOS == "windows") {
			for _, op := range objPaths {
				if pclnObj, replaces, perr := obj.EnsurePCLNObj(op, req.Target.GOOS, req.Target.GOARCH, req.Target.Triple, tmpDir); perr == nil && pclnObj != "" {
					if replaces {
						out.objs = append(out.objs, pclnObj)
					} else {
						out.objs = append(out.objs, op, pclnObj)
					}
				} else {
					out.objs = append(out.objs, op)
				}
			}
		} else {
			out.objs = append(out.objs, objPaths...)
		}
		out.objs = append(out.objs, asmObjs...)

		if reader.Pkg.Name == "main" {
			out.mainSym = mainEntrySym
			if out.mainSym == "" {
				out.mainSym = reader.Pkg.Path + ".main"
			}
			out.mainIsCoro = mainEntryIsCoro
		}
		out.objs = append(out.objs, cgoObjsByPath[pf.ImportPath]...)
		out.extraLinkFlags = append(out.extraLinkFlags, cgoFlagsByPath[pf.ImportPath]...)
		if req.Target.GOOS == "darwin" {
			if len(pf.DarwinFrameworks) > 0 {
				out.extraLinkFlags = append(out.extraLinkFlags, pf.DarwinFrameworks...)
			} else if len(pf.Sources) > 0 {
				out.extraLinkFlags = append(out.extraLinkFlags, extractDarwinFrameworks(pf.Sources)...)
			}
		}
		outs[idx] = out
		return nil
	})
	if cgErr != nil {
		return stats, cgErr
	}
	tCodegen := time.Now()

	// Precompute ThinLTO devirt targets if needed, then release all Phase 1-3
	// compiler IR / HIR / analysis tables before ThinLTO and native linking.
	var ltoWPDTargets map[string][]string
	if useLTO && reachRep != nil && !req.Opts.DebugInfo {
		ltoWPDTargets = collectWholeProgramDevirtTargets(hirReaders, reachRep)
	}
	checkedByPath = nil
	imp = nil
	inlineIdx = nil
	maySuspendIdx = nil
	reachRep = nil
	hirReaders = nil
	hirOnceByPath = nil

	stats.TotalPackages = 0
	var objFiles []string
	var initSyms []string
	var mainSym string
	var mainIsCoro bool
	var hasEmbeddedEntry bool
	var extraLinkFlags []string
	for idx, pf := range pkgs {
		o := outs[idx]
		if o.pruned {
			continue
		}
		stats.TotalPackages++
		if o.cacheHit {
			stats.CacheHits++
			stats.SkippedCodegen = append(stats.SkippedCodegen, pf.ImportPath)
		} else {
			stats.CacheMisses++
			stats.CompiledPkgs = append(stats.CompiledPkgs, pf.ImportPath)
		}
		objFiles = append(objFiles, o.objs...)
		if o.initSym != "" {
			initSyms = append(initSyms, o.initSym)
		}
		if o.mainSym != "" {
			mainSym = o.mainSym
			mainIsCoro = o.mainIsCoro
			if o.hasEmbeddedEntry {
				hasEmbeddedEntry = true
			}
		}
		extraLinkFlags = append(extraLinkFlags, o.extraLinkFlags...)
	}

	if mainSym == "" && !isLibraryBuild {
		return stats, fmt.Errorf("driver: entry package is not package main")
	}

	// Only emit a separate entry.o if main.o did not already embed C main(argc, argv)
	// (or library constructor for c-archive/c-shared).
	if !hasEmbeddedEntry && (mainSym != "" || isLibraryBuild) {
		if isLibraryBuild {
			mainSym = "__llgo2_lib_init"
			mainIsCoro = false
		} else if mainSym == "" {
			mainSym = "__llgo2_noop_main"
		}
		entryUnit := &backend.Unit{
			PkgPath:          "__llgo2_entry",
			Target:           req.Target,
			Types:            []hir.TypeDesc{{Kind: hir.TypeInvalid}},
			EntryMain:        mainSym,
			EntryMainIsCoro:  mainIsCoro,
			RuntimeInitFlags: runtimeInitFlags,
			InitSyms:         initSyms,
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
	}

	// Emit tiny weak-linkage GOROOT runtime hooks only when GOROOT stdlib
	// packages that reference them are actually in the build graph (cached by targetFP).
	needStdHooks := false
	for idx, pf := range pkgs {
		if outs[idx].pruned {
			continue
		}
		if pf.ImportPath == "internal/cpu" || pf.ImportPath == "internal/bytealg" {
			needStdHooks = true
			break
		}
	}
	if needStdHooks {
		hooksKey := "stdhooks_v3_" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte(targetFP)); return s[:8] }()) + bkKeySuffix
		if cachedHooks, hit := cache.LookupObj(hooksKey); hit {
			objFiles = append(objFiles, cachedHooks)
		} else if req.Backend != nil {
			if hooksObj, err := buildStdlibRuntimeHooksObj(req.Backend, req.Target, req.Opts, tmpDir); err == nil && hooksObj != "" {
				if cache != nil {
					if data, rerr := os.ReadFile(hooksObj); rerr == nil {
						if stored, serr := cache.StoreObj(hooksKey, data); serr == nil && stored != "" {
							hooksObj = stored
						}
					}
				}
				objFiles = append(objFiles, hooksObj)
			}
		}
	}

	allLibs := append(append([]string(nil), req.ExtraLibs...), extraLinkFlags...)
	if req.Opts.PGOGenDir != "" {
		allLibs = append(allLibs, "-fprofile-instr-generate")
	}
	if req.Opts.Sanitizer == "address" {
		allLibs = append(allLibs, "-fsanitize=address")
	} else if req.Opts.Sanitizer == "thread" {
		allLibs = append(allLibs, "-fsanitize=thread")
	}
	if req.Target != nil && !req.Target.Embedded && !req.Target.IsWasm() && req.Target.GOOS == "darwin" {
		allLibs = append(allLibs, "-lresolv", "-Wl,-stack_size,0x2000000")
		if req.Opts.OptLevel > backend.OptO0 && !req.Opts.DebugInfo && req.Opts.Sanitizer == "" {
			allLibs = append(allLibs, "-Wl,-dead_strip")
		}
	} else if req.Target != nil && !req.Target.Embedded && !req.Target.IsWasm() && (req.Target.GOOS == "linux" || req.Target.GOOS == "windows") && req.Opts.OptLevel > backend.OptO0 && req.Opts.Sanitizer == "" {
		allLibs = append(allLibs, "-Wl,--gc-sections")
	}
	rt := <-rtCh
	if rt.err != nil {
		return stats, rt.err
	}
	if req.CompileOnly {
		apiWg.Wait()
		return stats, nil
	}
	linkOut := req.OutputPath
	fwFmt := ""
	if req.Target != nil && req.Target.Embedded && req.OutputPath != "" {
		switch strings.ToLower(filepath.Ext(req.OutputPath)) {
		case ".bin":
			if strings.HasPrefix(strings.ToLower(req.Target.BinaryFormat), "esp32") {
				fwFmt = strings.ToLower(req.Target.BinaryFormat)
			} else {
				fwFmt = "bin"
			}
		case ".hex":
			fwFmt = "hex"
		case ".uf2":
			fwFmt = "uf2"
		case ".zip":
			fwFmt = "zip"
		case ".img":
			if strings.HasPrefix(strings.ToLower(req.Target.BinaryFormat), "esp32") {
				fwFmt = strings.ToLower(req.Target.BinaryFormat) + "-img"
			} else {
				fwFmt = "esp32c3-img"
			}
		}
		if fwFmt != "" {
			linkOut = filepath.Join(tmpDir, "firmware.elf")
		}
	}
	if useLTO {
		var bcFiles, nativeObjs []string
		for _, p := range objFiles {
			if isBitcodeFile(p) {
				bcFiles = append(bcFiles, p)
			} else {
				nativeObjs = append(nativeObjs, p)
			}
		}
		if len(rt.bcPaths) > 0 {
			bcFiles = append(bcFiles, rt.bcPaths...)
		}
		if len(bcFiles) > 0 {
			wpdTargets := ltoWPDTargets
			ltoOutDir := filepath.Join(tmpDir, "lto_objs")
			ltoCacheDir := ""
			if req.CacheDir != "" {
				ltoCacheDir = filepath.Join(req.CacheDir, "thinlto")
			}
			ltoObjs, lerr := ltoLinker.LinkThinLTO(bcFiles, ltoOutDir, ltoCacheDir, req.Opts.OptLevel, wpdTargets)
			if lerr != nil {
				apiWg.Wait()
				return stats, fmt.Errorf("driver: ThinLTO failed: %w", lerr)
			}
			if embedNativePCLN && req.Target != nil && !req.Target.Embedded && (req.Target.GOOS == "darwin" || req.Target.GOOS == "linux" || req.Target.GOOS == "windows") {
				for i, lo := range ltoObjs {
					if pclnObj, replaces, perr := obj.EnsurePCLNObj(lo, req.Target.GOOS, req.Target.GOARCH, req.Target.Triple, tmpDir); perr == nil && pclnObj != "" {
						if replaces {
							ltoObjs[i] = pclnObj
						} else {
							nativeObjs = append(nativeObjs, pclnObj)
						}
					}
				}
			}
			objFiles = append(ltoObjs, nativeObjs...)
		}
	}
	if req.VerbosePkgs {
		for idx, pf := range pkgs {
			if !outs[idx].pruned {
				fmt.Fprintln(os.Stderr, pf.ImportPath)
			}
		}
	}
	if req.Target != nil && req.Target.IsWasm() && (req.Opts.DebugInfo || req.DebugArtifactMode == "inline" || req.DebugArtifactMode == "external") {
		allLibs = append(allLibs, "--llgo2-preserve-debug")
	}
	if req.Session != nil && req.Session.Sem != nil {
		req.Session.Sem <- struct{}{}
	}
	var linkErr error
	switch req.BuildMode {
	case "c-archive":
		var exports []string
		for _, pf := range pkgs {
			if r, ok := ensureHIR(pf.ImportPath); ok && r != nil && r.Pkg != nil {
				for fi := range r.Pkg.Funcs {
					fs := &r.Pkg.Funcs[fi]
					if (fs.Flags & hir.FlagExport) != 0 {
						exports = append(exports, r.Pkg.Str(fs.Sym))
					}
				}
			}
		}
		linkErr = linkCArchive(objFiles, rt.obj, linkOut, exports)
	case "c-shared":
		linkErr = linkCShared(req.Target, objFiles, rt.obj, allLibs, linkOut, hasCCallback)
	default:
		linkErr = linkObjectsForTarget(req.Target, req.CacheDir, objFiles, rt.obj, allLibs, linkOut, hasCCallback)
	}
	if req.Session != nil && req.Session.Sem != nil {
		<-req.Session.Sem
	}
	if linkErr != nil {
		apiWg.Wait()
		return stats, linkErr
	}
	if fwFmt != "" {
		if err := firmware.ConvertELF(linkOut, req.OutputPath, fwFmt, req.Target.UF2FamilyID); err != nil {
			apiWg.Wait()
			return stats, err
		}
	}
	if req.Target != nil && req.Target.IsWasm() && req.OutputPath != "" {
		if err := postProcessWasmArtifacts(req); err != nil {
			apiWg.Wait()
			return stats, err
		}
	}
	if req.Target != nil && !req.Target.IsWasm() && !req.Target.Embedded && req.PclntabMode == "external" && req.OutputPath != "" &&
		(req.BuildMode == "" || req.BuildMode == "default" || req.BuildMode == "exe") {
		if _, perr := obj.WriteExternalPCLN(linkOut, req.Target.GOOS, req.Target.GOARCH, objFiles); perr != nil {
			apiWg.Wait()
			return stats, fmt.Errorf("driver: write external pclntab: %w", perr)
		}
	}
	apiWg.Wait()
	if prof {
		tLink := time.Now()
		dumpSelfMemProf("p3_codegen")
		fmt.Fprintf(os.Stderr, "[llgo2-profile] total=%v load=%v cgo=%v spec=%v hir=%v reach=%v codegen=%v link=%v (pkgs=%d hits=%d misses=%d compiled=%v)\n",
			tLink.Sub(t0).Round(time.Millisecond),
			tLoad.Sub(t0).Round(time.Millisecond),
			tCgo.Sub(tLoad).Round(time.Millisecond),
			tSpec.Sub(tCgo).Round(time.Millisecond),
			tHIR.Sub(tSpec).Round(time.Millisecond),
			tReach.Sub(tHIR).Round(time.Millisecond),
			tCodegen.Sub(tReach).Round(time.Millisecond),
			tLink.Sub(tCodegen).Round(time.Millisecond),
			stats.TotalPackages, stats.CacheHits, stats.CacheMisses, stats.CompiledPkgs)
	}
	return stats, nil
}

func dumpSelfMemProf(tag string) {
	dir := os.Getenv("LLGO2_SELF_MEMPROFILE")
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o755)
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(os.Stderr, "[memprof %s] HeapAlloc=%.1fMB HeapInuse=%.1fMB HeapSys=%.1fMB\n",
		tag, float64(ms.HeapAlloc)/(1024*1024), float64(ms.HeapInuse)/(1024*1024), float64(ms.HeapSys)/(1024*1024))
	if f, err := os.Create(filepath.Join(dir, tag+".heap.prof")); err == nil {
		_ = pprof.WriteHeapProfile(f)
		_ = f.Close()
	}
}

func postProcessWasmArtifacts(req BuildModuleRequest) error {
	if req.DebugArtifactMode == "" && req.PclntabMode == "" {
		return nil
	}
	wasmPath := req.OutputPath
	switch ext := strings.ToLower(filepath.Ext(wasmPath)); ext {
	case ".js", ".mjs", ".html":
		cand := strings.TrimSuffix(wasmPath, ext) + ".wasm"
		if _, err := os.Stat(cand); err == nil {
			wasmPath = cand
		}
	}
	raw, err := os.ReadFile(wasmPath)
	if err != nil {
		return err
	}
	if req.PclntabMode == "external" {
		loadMode := req.PclntabLoad
		if loadMode == "" {
			loadMode = "lazy"
		}
		sc, err := wasmpack.BuildPclntabSidecar(raw, loadMode)
		if err != nil {
			return fmt.Errorf("driver: build external pclntab: %w", err)
		}
		sidecarPath := wasmPath + ".pclntab"
		if err := os.WriteFile(sidecarPath, sc.Encode(), 0o644); err != nil {
			return fmt.Errorf("driver: write external pclntab %q: %w", sidecarPath, err)
		}
		jsLoaderPath := wasmPath + ".pclntab.js"
		js := wasmpack.RenderPclntabJSLoader(filepath.Base(sidecarPath), loadMode)
		if err := os.WriteFile(jsLoaderPath, []byte(js), 0o644); err != nil {
			return fmt.Errorf("driver: write external pclntab loader %q: %w", jsLoaderPath, err)
		}
	}
	switch req.DebugArtifactMode {
	case "external":
		debugPath := strings.TrimSuffix(wasmPath, ".wasm") + ".debug.wasm"
		deployed, debugMod, err := wasmpack.ExternalizeDWARF(raw, filepath.Base(debugPath))
		if err != nil {
			return fmt.Errorf("driver: externalize Wasm DWARF: %w", err)
		}
		if err := os.WriteFile(debugPath, debugMod, 0o644); err != nil {
			return fmt.Errorf("driver: write external debug Wasm %q: %w", debugPath, err)
		}
		if err := os.WriteFile(wasmPath, deployed, 0o644); err != nil {
			return fmt.Errorf("driver: write deployed Wasm %q: %w", wasmPath, err)
		}
	case "none":
		stripped, err := wasmpack.StripDWARF(raw)
		if err != nil {
			return fmt.Errorf("driver: strip Wasm DWARF: %w", err)
		}
		if err := os.WriteFile(wasmPath, stripped, 0o644); err != nil {
			return fmt.Errorf("driver: write stripped Wasm %q: %w", wasmPath, err)
		}
	}
	return nil
}

func collectWholeProgramDevirtTargets(readers map[string]*hir.Reader, reachRep *reach.Report) map[string][]string {
	if reachRep == nil || len(readers) == 0 {
		return nil
	}
	slotSet := make(map[string]map[string]struct{})
	ifaceKeyFor := func(pkg *hir.Package, ifaceTid hir.TypeID) string {
		if pkg == nil || ifaceTid == 0 || int(ifaceTid) >= len(pkg.Types) {
			return ""
		}
		td := pkg.Types[ifaceTid]
		if td.Kind != hir.TypeInterface || len(td.Fields) == 0 {
			return ""
		}
		var b strings.Builder
		for mi, f := range td.Fields {
			if mi > 0 {
				b.WriteByte(';')
			}
			b.WriteString(pkg.Str(f.Name))
			b.WriteByte('(')
			if f.Type > 0 && int(f.Type) < len(pkg.Types) {
				firstOut := true
				for _, pfd := range pkg.Types[f.Type].Fields {
					var pk uint8
					if pfd.Type > 0 && int(pfd.Type) < len(pkg.Types) {
						pk = uint8(pkg.Types[pfd.Type].Kind)
					}
					if pfd.Offset == 0 {
						fmt.Fprintf(&b, "%d,", pk)
					} else {
						if firstOut {
							b.WriteString("->")
							firstOut = false
						}
						fmt.Fprintf(&b, "%d,", pk)
					}
				}
			}
			b.WriteByte(')')
		}
		return b.String()
	}
	for impPath, r := range readers {
		if r == nil || r.Pkg == nil || !reachRep.ReachablePkgs[impPath] {
			continue
		}
		keepVTs := reachRep.ReachableVTables[impPath]
		pkg := r.Pkg
		for vi := range pkg.VTables {
			if keepVTs != nil && !keepVTs[vi] {
				continue
			}
			vt := &pkg.VTables[vi]
			if len(vt.Methods) == 0 || vt.IfaceType == 0 {
				continue
			}
			ikey := ifaceKeyFor(pkg, vt.IfaceType)
			if ikey == "" {
				continue
			}
			for si, msymID := range vt.Methods {
				msym := pkg.Str(msymID)
				if msym == "" {
					continue
				}
				k := fmt.Sprintf("%s#%d", ikey, si)
				s := slotSet[k]
				if s == nil {
					s = make(map[string]struct{}, 2)
					slotSet[k] = s
				}
				s[msym] = struct{}{}
			}
		}
	}
	if len(slotSet) == 0 {
		return nil
	}
	out := make(map[string][]string, len(slotSet))
	for k, s := range slotSet {
		if len(s) == 0 || len(s) > 2 {
			continue
		}
		tgts := make([]string, 0, len(s))
		for sym := range s {
			tgts = append(tgts, sym)
		}
		sort.Strings(tgts)
		out[k] = tgts
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func hirUsesRuntimeBuiltins(r *hir.Reader) bool {
	if r == nil || r.Pkg == nil {
		return false
	}
	types := r.Pkg.Types
	for i := range types {
		if types[i].Kind == hir.TypeMap {
			return true
		}
	}
	isIntKind := func(k hir.TypeKind) bool {
		return (k >= hir.TypeInt && k <= hir.TypeUintptr)
	}
	isRuneSlice := func(tid hir.TypeID) bool {
		if int(tid) >= len(types) || types[tid].Kind != hir.TypeSlice {
			return false
		}
		elem := types[tid].Elem
		return int(elem) < len(types) && types[elem].Kind == hir.TypeInt32
	}
	var checkExpr func(e *hir.Expr) bool
	checkExpr = func(e *hir.Expr) bool {
		if e == nil {
			return false
		}
		switch e.Kind {
		case hir.ExprStrNextRune:
			return true
		case hir.ExprBinary:
			if e.Op == hir.BinDiv && int(e.Type) < len(types) {
				k := types[e.Type].Kind
				if k == hir.TypeComplex64 || k == hir.TypeComplex128 {
					return true
				}
			}
		case hir.ExprConvert:
			if len(e.Args) >= 1 && int(e.Type) < len(types) && int(e.Args[0].Type) < len(types) {
				dstK := types[e.Type].Kind
				srcT := e.Args[0].Type
				srcK := types[srcT].Kind
				if dstK == hir.TypeString && (isIntKind(srcK) || isRuneSlice(srcT)) {
					return true
				}
				if srcK == hir.TypeString && isRuneSlice(e.Type) {
					return true
				}
			}
		}
		for i := range e.Args {
			if checkExpr(&e.Args[i]) {
				return true
			}
		}
		return false
	}
	var checkStmts func(stmts []hir.Stmt) bool
	checkStmts = func(stmts []hir.Stmt) bool {
		for i := range stmts {
			st := &stmts[i]
			if checkExpr(&st.Cond) || checkExpr(&st.Target) || checkExpr(&st.Expr) {
				return true
			}
			if checkStmts(st.Body) || checkStmts(st.ElseBody) || checkStmts(st.Post) {
				return true
			}
		}
		return false
	}
	for i := range r.Pkg.Funcs {
		fs := &r.Pkg.Funcs[i]
		if (fs.Flags & hir.FlagHasBody) == 0 {
			continue
		}
		body, err := r.DecodeBodyTransient(fs.ID)
		if err != nil || body == nil {
			continue
		}
		if checkStmts(body.Stmts) {
			return true
		}
	}
	return false
}

func pkgHasGenericDecls(cp *frontend.CheckedPackage) bool {
	if cp == nil {
		return false
	}
	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			switch d := decl.(type) {
			case *syntax.FuncDecl:
				if len(d.TParamList) > 0 {
					return true
				}
				if d.Recv != nil {
					rt := d.Recv.Type
					if p, ok := rt.(*syntax.Operation); ok && p.Op == syntax.Mul && p.Y == nil {
						rt = p.X
					}
					if _, ok := rt.(*syntax.IndexExpr); ok {
						return true
					}
				}
			case *syntax.TypeDecl:
				if len(d.TParamList) > 0 {
					return true
				}
			}
		}
	}
	return false
}

func hashReachKey(keepFuncs map[hir.FuncID]bool, keepVTs map[int]bool, prunedInitStmts map[int]bool, pruneReflect bool) string {
	ids := make([]int, 0, len(keepFuncs))
	for fid := range keepFuncs {
		ids = append(ids, int(fid))
	}
	sort.Ints(ids)
	h := sha256.New()
	if pruneReflect {
		h.Write([]byte("nr:"))
	} else {
		h.Write([]byte("rf:"))
	}
	for _, id := range ids {
		fmt.Fprintf(h, "%d,", id)
	}
	if len(keepVTs) > 0 {
		vids := make([]int, 0, len(keepVTs))
		for vi := range keepVTs {
			vids = append(vids, vi)
		}
		sort.Ints(vids)
		h.Write([]byte(";vt:"))
		for _, vi := range vids {
			fmt.Fprintf(h, "%d,", vi)
		}
	}
	if len(prunedInitStmts) > 0 {
		pids := make([]int, 0, len(prunedInitStmts))
		for si := range prunedInitStmts {
			pids = append(pids, si)
		}
		sort.Ints(pids)
		h.Write([]byte(";pi:"))
		for _, si := range pids {
			fmt.Fprintf(h, "%d,", si)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// isBitcodeFile returns true if path begins with raw LLVM bitcode ('B','C',0xc0,0xde)
// or Darwin/ELF LLVM bitcode wrapper (0xde,0xc0,0x17,0x0b).
func isBitcodeFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	n, err := f.Read(hdr[:])
	if err != nil || n < 4 {
		return false
	}
	if hdr[0] == 'B' && hdr[1] == 'C' && hdr[2] == 0xc0 && hdr[3] == 0xde {
		return true
	}
	if hdr[0] == 0xde && hdr[1] == 0xc0 && hdr[2] == 0x17 && hdr[3] == 0x0b {
		return true
	}
	return false
}

// asmSrcHasDirectives reports whether a Plan 9 .s source file contains actual
// assembly definitions (TEXT/GLOBL/DATA) rather than being an empty marker file
// like stdlib's dummy.s.
func asmSrcHasDirectives(src string) bool {
	for _, line := range strings.Split(src, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/*") || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(s, "TEXT ") || strings.HasPrefix(s, "TEXT\t") ||
			strings.HasPrefix(s, "GLOBL ") || strings.HasPrefix(s, "GLOBL\t") ||
			strings.HasPrefix(s, "DATA ") || strings.HasPrefix(s, "DATA\t") {
			return true
		}
	}
	return false
}


