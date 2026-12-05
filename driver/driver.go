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
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/driver/builddag"
	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/driver/native"
	"github.com/xgo-dev/llgo2/driver/reach"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/internal/plan9asm"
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
	RuntimeC        string
	OutputPath      string
	ExtraLibs       []string
	StringOverrides map[string]string // -ldflags -X pkg.var=val
	FieldTrackSym   string            // -ldflags -k=pkg.var (with GOEXPERIMENT=fieldtrack)
}

// BuildModuleRequest describes a full multi-package module build with optional
// GOROOT standard library reuse, source overlays, LLGoFiles native compilation,
// and persistent ActionID incremental caching.
type BuildModuleRequest struct {
	ModuleDir  string
	EntryPkg   string   // e.g. "." or "./cmd/app"
	EntryFiles []string // Optional explicit .go files (e.g. `llgo2 build a.go b.go`)
	GOROOT     string
	Target     *target.Spec
	Backend    backend.Backend
	Opts       backend.Options
	CacheDir   string
	Overlay    map[string]string
	ExtraPkgs  map[string]*PackageFiles // Optional in-memory package overrides (used by TestModule)
	RuntimeC        string
	OutputPath      string
	ExtraLibs       []string
	StringOverrides map[string]string // -ldflags -X pkg.var=val
	FieldTrackSym   string            // -ldflags -k=pkg.var (with GOEXPERIMENT=fieldtrack)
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
	unit, err := buildBackendUnit(reader, req.Target, true, int(req.Opts.OptLevel), false, nil, nil, nil, nil, unitBuildExtra{})
	if err != nil {
		return nil, err
	}
	return req.Backend.CompileUnit(unit, req.Opts)
}

// BuildExecutable compiles a single package and links it into an executable.
func BuildExecutable(req CompileRequest) (*backend.Result, error) {
	req.Opts.EmitObject = true
	if sourcesUseMap(req.Sources) && runtime.GOROOT() != "" {
		// Go maps are backed by unmodified GOROOT internal/runtime/maps via runtime.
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
		cacheDir := ""
		if userCache, cerr := os.UserCacheDir(); cerr == nil {
			cacheDir = filepath.Join(userCache, "llgo2", "build-cache")
		}
		if _, err := BuildModule(BuildModuleRequest{
			ModuleDir:       tmpMod,
			EntryPkg:        ".",
			GOROOT:          runtime.GOROOT(),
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
	entryPkg := req.EntryPkg
	mod, err := ParseGoMod(req.ModuleDir)
	if err != nil && os.IsNotExist(err) {
		absDir, aerr := filepath.Abs(req.ModuleDir)
		if aerr != nil {
			absDir = req.ModuleDir
		}
		// Walk upward looking for enclosing go.mod.
		cur := absDir
		for {
			if _, serr := os.Stat(filepath.Join(cur, "go.mod")); serr == nil {
				if m, perr := ParseGoMod(cur); perr == nil {
					mod = m
					err = nil
					if len(req.EntryFiles) == 0 && (entryPkg == "" || entryPkg == ".") {
						if rel, rerr := filepath.Rel(cur, absDir); rerr == nil && rel != "" && rel != "." {
							entryPkg = "./" + filepath.ToSlash(rel)
						}
					}
					break
				}
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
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
				Replaces:  make(map[string]string),
			}
			err = nil
		}
	}
	if err != nil {
		return nil, err
	}
	cache, err := NewCache(req.CacheDir)
	if err != nil {
		return nil, err
	}
	var expStore *exportcache.Store
	if req.CacheDir != "" {
		expStore = exportcache.New(filepath.Join(req.CacheDir, "exp"))
	}
	prof := os.Getenv("LLGO2_PROFILE") != ""
	profDetail := os.Getenv("LLGO2_PROFILE") == "2"
	t0 := time.Now()
	loader := NewLoader(mod, req.GOROOT, req.Target, req.Overlay)
	loader.Exp = expStore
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
	pkgs, err = preprocessCgoGraph(loader, pkgs, req, tmpDir, cgoObjsByPath, cgoFlagsByPath)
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
		obj string
		err error
	}
	rtCh := make(chan rtRes, 1)
	if req.RuntimeC != "" {
		go func() {
			obj, rerr := cache.GetOrCompileRuntime(req.RuntimeC, req.Target.GOOS, targetFP, req.Opts.OptLevel, tmpDir)
			rtCh <- rtRes{obj: obj, err: rerr}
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
	var stateMu sync.RWMutex
	depHIRs := make(map[string]*hir.Package, len(pkgs))
	hirReaders := make(map[string]*hir.Reader, len(pkgs))
	checkedByPath := make(map[string]*frontend.CheckedPackage, len(pkgs))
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
			if lr, hit := cache.LookupHIR(actionIDs[impPath]); hit {
				stateMu.Lock()
				if hirReaders[impPath] == nil {
					depHIRs[impPath] = lr.Pkg
					hirReaders[impPath] = lr
				}
				stateMu.Unlock()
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

	// Phase 1: Parallel Frontend + Unified HIR DAG.
	// Cache-hit packages defer decoding .llgounified until actually needed
	// (either as a direct/referenced dep of a cache-miss package, or on a
	// reachability cache miss), eliminating ~90% of warm-build HIR I/O.
	hirErr := builddag.Run(context.Background(), dagNodes, 0, func(ctx context.Context, impPath string) error {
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
			apiKey := computeAPIKey(pf, targetFP)
			tKey := typeKeys[pf.ImportPath]
			srcs := pf.Sources
			checkedPkg := cp.Pkg
			apiWg.Add(1)
			go func() {
				defer apiWg.Done()
				expStore.PutAPI(apiKey, srcs)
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

		hirPkg := hir.BuildWithDepsAndAST(hirCP, depHIRSnap, astSnap)
		if pf.HasAsmFiles() {
			_ = pf.EnsureAsmFiles()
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
		if cache != nil {
			if err := cache.StoreHIR(aid, hirBlob); err != nil {
				return err
			}
		}
		reader, err := hir.Open(hirBlob)
		if err != nil {
			return err
		}
		stateMu.Lock()
		depHIRs[pf.ImportPath] = hirPkg
		hirReaders[pf.ImportPath] = reader
		checkedByPath[pf.ImportPath] = cp
		stateMu.Unlock()
		return nil
	})
	if hirErr != nil {
		return stats, hirErr
	}
	tHIR := time.Now()

	// Phase 2: Closed-world reachability & pure-init / reflect method-table pruning!
	// Unreachable pure-init packages (such as `unicode` when only bytes.Buffer is used)
	// skip MIR + LLVM 22 codegen and linking completely.
	var reachRep *reach.Report
	var cachedPlan *cachedReachPlan
	pruneReflect := false
	needFieldTrack := req.FieldTrackSym != "" && HasGoExperiment("fieldtrack") && len(pkgs) > 0
	var ftReachRep *reach.Report
	wantOptReach := req.Opts.OptLevel > backend.OptO0 && !req.Opts.DebugInfo && len(pkgs) > 0
	var reachCacheKey string

	if (wantOptReach || needFieldTrack) && len(pkgs) > 0 {
		knownPkgs := make(map[string]bool, len(pkgs))
		for _, pf := range pkgs {
			knownPkgs[pf.ImportPath] = true
		}
		asmRefs := make(map[string][]string)
		for _, pf := range pkgs {
			if !pf.HasAsmFiles() {
				continue
			}
			_ = pf.EnsureAsmFiles()
			if len(pf.AsmFiles) == 0 {
				continue
			}
			srcs := make([]string, len(pf.AsmFiles))
			for i, af := range pf.AsmFiles {
				srcs[i] = af.Src
			}
			asmRefs[pf.ImportPath] = reach.ExtractAsmPkgRefs(srcs, knownPkgs)
		}

		// Warm-build fast path: look up cached whole-program reachability plan
		// keyed by dependency ActionIDs + entry package's interprocedural ref graph.
		if wantOptReach && !needFieldTrack && len(req.StringOverrides) == 0 && cache != nil {
			if entryR, ok := ensureHIR(entryPath); ok {
				reachCacheKey = computeReachCacheKey(targetFP, pkgs, actionIDs, entryPath, entryR, asmRefs)
				if raw, hit := cache.LookupReach(reachCacheKey); hit {
					if plan, decOK := decodeReachPlan(raw); decOK && len(plan.pkgs) == len(pkgs) {
						// Verify every reachable non-entry package has a cached .o on disk;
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
							if req.Opts.FloatToUint32Sat {
								okKey += "_f2u"
							}
							if _, ohit := cache.LookupObj(okKey); !ohit {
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
			rep := reach.Analyze(entryPath, hirReaders, asmRefs)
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
			plan := buildReachPlanFromReport(pkgs, hirReaders, reachRep, pruneReflect, allInitSyms, entryPath)
			_ = cache.StoreReach(reachCacheKey, encodeReachPlan(plan))
		}
	}

	// Precompute deterministic objKeys + fast cache lookup BEFORE building the
	// cross-package inline index, so warm builds with 99% cache hits only scan
	// packages imported by actual cache-miss packages (inspired by llgo #3220).
	objKeysByPath := make(map[string]string, len(pkgs))
	cachedObjByPath := make(map[string]string, len(pkgs))
	var missPaths []string
	var mainInitHash string
	{
		ih := sha256.New()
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
			if req.Opts.FloatToUint32Sat {
				objKey += "_f2u"
			}
			objKeysByPath[pf.ImportPath] = objKey
			if cached, hit := cache.LookupObj(objKey); hit {
				cachedObjByPath[pf.ImportPath] = cached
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
			prunedInitStmts := reachRep.PrunedInitStmts[pf.ImportPath]
			objKey = aid + "_f" + hashReachKey(keepFuncs, prunedInitStmts, pruneReflect)
		} else if pruneReflect {
			objKey = aid + "_nr"
		}
		r := hirReaders[pf.ImportPath]
		if r != nil && r.Pkg != nil && r.Pkg.Name == "main" {
			objKey += "_em_" + mainInitHash
		}
		if req.Opts.FloatToUint32Sat {
			objKey += "_f2u"
		}
		if ovs := pkgStrOverrides[pf.ImportPath]; len(ovs) > 0 {
			objKey += "_x_" + hashStringOverrides(ovs)
		}
		objKeysByPath[pf.ImportPath] = objKey
		if cached, hit := cache.LookupObj(objKey); hit {
			cachedObjByPath[pf.ImportPath] = cached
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
	if req.Opts.OptLevel >= backend.OptO2 && !req.Opts.DebugInfo && len(missPaths) > 0 {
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
				if cp := checkedByPath[p]; cp != nil && cp.Info != nil {
					for _, obj := range cp.Info.Uses {
						if obj != nil && obj.Pkg() != nil && obj.Pkg().Path() != "" {
							scopePkgs[obj.Pkg().Path()] = true
						}
					}
					for _, sel := range cp.Info.Selections {
						if sel != nil && sel.Obj() != nil && sel.Obj().Pkg() != nil && sel.Obj().Pkg().Path() != "" {
							scopePkgs[sel.Obj().Pkg().Path()] = true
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
		inlineIdx = buildCrossPkgInlineIndex(hirReaders, actionIDs, reachRep, scopePkgs)
	}

	tReach := time.Now()
	cgWorkers := runtime.GOMAXPROCS(0)
	if cgWorkers > 12 {
		cgWorkers = 12 // Avoid trapping giant LLVM -O2 units on slower efficiency cores.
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
		var hasLLGoFiles bool
		var pkgKind directive.PackageKind
		var pkgArg string
		var reader *hir.Reader
		if cachedPlan != nil {
			m := cachedPlan.pkgs[impPath]
			isMainPkg = m.pkgName == "main"
			pkgPath = m.pkgPath
			wantInit = (m.hasInit && m.reachableInit) || len(pkgStrOverrides[impPath]) > 0
			hasLLGoFiles = m.hasLLGoFiles
			pkgKind = m.pkgKind
			pkgArg = m.pkgArg
			if impPath == entryPath || hasLLGoFiles {
				reader, _ = ensureHIR(impPath)
			}
			if impPath == entryPath {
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
			hasLLGoFiles = reader.Pkg.LLGoFiles != nil
			pkgKind = reader.Pkg.PkgKind
			pkgArg = reader.Pkg.PkgArg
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
			if cachedAsm := cache.LookupAsm(aid); len(cachedAsm) > 0 {
				return cachedAsm, nil
			}
			if err := pf.EnsureSources(); err != nil {
				return nil, fmt.Errorf("package %s: %w", pf.ImportPath, err)
			}
			llComp, ok := req.Backend.(backend.LLCompiler)
			if !ok {
				return nil, fmt.Errorf("package %s: backend does not support compiling Plan 9 assembly (.ll)", pf.ImportPath)
			}
			cp := checkedByPath[impPath]
			if cp == nil {
				var perr error
				cp, perr = frontend.ParseAndCheck(frontend.Config{
					PkgPath:   pf.ImportPath,
					PkgDir:    pf.Dir,
					GoVersion: pf.GoVersion,
					Target:    req.Target,
					Importer:  imp,
				}, pf.Sources)
				if perr != nil {
					return nil, fmt.Errorf("package %s: %w", pf.ImportPath, perr)
				}
			}
			pkgSnap := imp.snapshotPkgs()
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
			if cache != nil && len(asmObjBytes) > 0 {
				return cache.StoreAsm(aid, asmObjBytes)
			}
			return uncachedPaths, nil
		}

		if cachedObj, hit := cachedObjByPath[impPath]; hit {
			asmObjs, err := compilePkgAsm()
			if err != nil {
				return err
			}
			out.cacheHit = true
			out.objs = append(out.objs, cachedObj)
			if req.Target != nil && (req.Target.GOOS == "darwin" || req.Target.GOOS == "linux") {
				if pclnObj, perr := ensureObjPCLNObj(cachedObj, req.Target.GOOS, req.Target.GOARCH, req.Target.Triple, tmpDir); perr == nil && pclnObj != "" {
					out.objs = append(out.objs, pclnObj)
				}
			}
			out.objs = append(out.objs, asmObjs...)
			if isMainPkg {
				out.mainSym = pkgPath + ".main"
				out.hasEmbeddedEntry = true
			}
			if hasLLGoFiles && reader != nil && reader.Pkg.LLGoFiles != nil {
				nfObjs, err := compileLLGoFiles(pf.Dir, reader.Pkg.LLGoFiles, targetFP, req.CacheDir, tmpDir)
				if err != nil {
					return err
				}
				out.objs = append(out.objs, nfObjs...)
			}
			out.objs = append(out.objs, cgoObjsByPath[pf.ImportPath]...)
			out.extraLinkFlags = append(out.extraLinkFlags, cgoFlagsByPath[pf.ImportPath]...)
			if pkgKind == directive.PkgLinkExtern && pkgArg != "" {
				out.extraLinkFlags = append(out.extraLinkFlags, strings.Fields(pkgArg)...)
			}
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

		tPkgStart := time.Now()
		// Cache miss: MIR -> passes -> LLVM 22 object emission (ONLY reachable functions)!
		extra := unitBuildExtra{
			stringOverrides: pkgStrOverrides[impPath],
		}
		unit, err := buildBackendUnit(reader, req.Target, false, int(req.Opts.OptLevel), pruneReflect, keepFuncs, keepVTs, prunedInitStmts, inlineIdx, extra)
		if err != nil {
			return err
		}
		tPkgMIR := time.Now()
		if isMainPkg {
			unit.InitSyms = allInitSyms
			unit.EntryMain = reader.Pkg.Path + ".main"
			if unit.EntryMainIsCoro {
				unit.EntryMain = reader.Pkg.Path + ".main$spawn"
			}
			out.hasEmbeddedEntry = true
		}
		opts := req.Opts
		opts.EmitObject = true
		res, err := req.Backend.CompileUnit(unit, opts)
		if err != nil {
			return fmt.Errorf("codegen %s: %w", pf.ImportPath, err)
		}
		if profDetail && time.Since(tPkgStart) >= 30*time.Millisecond {
			fmt.Fprintf(os.Stderr, "  [cg] %-32s total=%4dms mir=%3dms llvm=%4dms funcs=%d\n",
				pf.ImportPath, time.Since(tPkgStart).Milliseconds(), tPkgMIR.Sub(tPkgStart).Milliseconds(),
				time.Since(tPkgMIR).Milliseconds(), len(unit.Funcs))
		}

		// Compile real Plan 9 assembly (.s) files BEFORE caching the Go object so
		// failed asm translation never leaves a partial object-only cache entry.
		asmObjs, err := compilePkgAsm()
		if err != nil {
			return err
		}

		var objPath string
		if cache != nil {
			objPath, err = cache.StoreObj(objKey, res.Object)
			if err != nil {
				return err
			}
		} else {
			objPath = filepath.Join(tmpDir, fmt.Sprintf("pkg_%d.o", idx))
			if err := os.WriteFile(objPath, res.Object, 0o644); err != nil {
				return err
			}
		}
		out.objs = append(out.objs, objPath)
		if req.Target != nil && (req.Target.GOOS == "darwin" || req.Target.GOOS == "linux") {
			if pclnObj, perr := ensureObjPCLNObj(objPath, req.Target.GOOS, req.Target.GOARCH, req.Target.Triple, tmpDir); perr == nil && pclnObj != "" {
				out.objs = append(out.objs, pclnObj)
			}
		}
		out.objs = append(out.objs, asmObjs...)

		if reader.Pkg.Name == "main" {
			out.mainSym = reader.Pkg.Path + ".main"
			if unit.EntryMainIsCoro {
				out.mainSym = reader.Pkg.Path + ".main$spawn"
				out.mainIsCoro = true
			}
		}
		if reader.Pkg.LLGoFiles != nil {
			nfObjs, err := compileLLGoFiles(pf.Dir, reader.Pkg.LLGoFiles, targetFP, req.CacheDir, tmpDir)
			if err != nil {
				return err
			}
			out.objs = append(out.objs, nfObjs...)
		}
		out.objs = append(out.objs, cgoObjsByPath[pf.ImportPath]...)
		out.extraLinkFlags = append(out.extraLinkFlags, cgoFlagsByPath[pf.ImportPath]...)
		if reader.Pkg.PkgKind == directive.PkgLinkExtern && reader.Pkg.PkgArg != "" {
			out.extraLinkFlags = append(out.extraLinkFlags, strings.Fields(reader.Pkg.PkgArg)...)
		}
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

	if mainSym == "" {
		return stats, fmt.Errorf("driver: entry package is not package main")
	}

	// Only emit a separate entry.o if main.o did not already embed C main(argc, argv).
	if !hasEmbeddedEntry {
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
		hooksKey := "stdhooks_v2_" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte(targetFP)); return s[:8] }())
		if cachedHooks, hit := cache.LookupObj(hooksKey); hit {
			objFiles = append(objFiles, cachedHooks)
		} else if llComp, ok := req.Backend.(backend.LLCompiler); ok {
			if hooksObj, err := buildStdlibRuntimeHooksObj(llComp, req.Target, req.Opts, tmpDir); err == nil && hooksObj != "" {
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
	if req.Target != nil && req.Target.GOOS == "darwin" {
		allLibs = append(allLibs, "-lresolv", "-Wl,-stack_size,0x2000000")
		if req.Opts.OptLevel > backend.OptO0 && !req.Opts.DebugInfo {
			allLibs = append(allLibs, "-Wl,-dead_strip")
		}
	} else if req.Target != nil && req.Target.GOOS == "linux" && req.Opts.OptLevel > backend.OptO0 && !req.Opts.DebugInfo {
		allLibs = append(allLibs, "-Wl,--gc-sections")
	}
	rt := <-rtCh
	if rt.err != nil {
		return stats, rt.err
	}
	if err := linkObjectsForTarget(req.Target, req.CacheDir, objFiles, rt.obj, allLibs, req.OutputPath); err != nil {
		apiWg.Wait()
		return stats, err
	}
	apiWg.Wait()
	if prof {
		tLink := time.Now()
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

func hashReachKey(keepFuncs map[hir.FuncID]bool, prunedInitStmts map[int]bool, pruneReflect bool) string {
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

func buildBackendUnit(reader *hir.Reader, spec *target.Spec, synthMain bool, optLevel int, pruneReflect bool, keepFuncs map[hir.FuncID]bool, keepVTs map[int]bool, prunedInitStmts map[int]bool, inlineIdx *crossPkgInlineIndex, extra unitBuildExtra) (*backend.Unit, error) {
	unit := &backend.Unit{
		PkgPath: reader.Pkg.Path,
		Target:  spec,
		Types:   reader.Pkg.Types,
		Strings: reader.Pkg.Strings,
	}
	if len(reader.Pkg.Files) > 0 {
		unit.Files = make([]string, len(reader.Pkg.Files))
		for i, fsid := range reader.Pkg.Files {
			unit.Files[i] = reader.Pkg.Str(fsid)
		}
	}

	for vi, vt := range reader.Pkg.VTables {
		if keepVTs != nil && !keepVTs[vi] {
			// Pruned vtable: keep index placeholder only (ConcreteType=0) so
			// cshim_rtti.cpp emits ZERO RTTI/ctor entries for dead types.
			unit.VTables = append(unit.VTables, backend.VTableDecl{})
			continue
		}
		ms := make([]string, len(vt.Methods))
		for i, m := range vt.Methods {
			ms[i] = reader.Pkg.Str(m)
		}
		var amNames, amSyms, amDirectSyms []string
		if !pruneReflect {
			amNames = make([]string, len(vt.AllMethodNames))
			amSyms = make([]string, len(vt.AllMethodSyms))
			amDirectSyms = make([]string, len(vt.AllMethodNames))
			for i := range vt.AllMethodNames {
				amNames[i] = reader.Pkg.Str(vt.AllMethodNames[i])
				amSyms[i] = reader.Pkg.Str(vt.AllMethodSyms[i])
				if i < len(vt.AllMethodDirectSyms) && vt.AllMethodDirectSyms[i] != 0 {
					amDirectSyms[i] = reader.Pkg.Str(vt.AllMethodDirectSyms[i])
				}
			}
		}
		unit.VTables = append(unit.VTables, backend.VTableDecl{
			Sym:                 reader.Pkg.Str(vt.Sym),
			ConcreteSym:         reader.Pkg.Str(vt.ConcreteSym),
			ConcreteType:        vt.ConcreteType,
			TypeHash:            vt.TypeHash,
			Methods:             ms,
			AllMethodNames:      amNames,
			AllMethodSyms:       amSyms,
			AllMethodDirectSyms: amDirectSyms,
		})
	}

	for _, g := range reader.Pkg.Globals {
		unit.Globals = append(unit.Globals, backend.GlobalDecl{
			Sym:        reader.Pkg.Str(g.Sym),
			Type:       g.Type,
			IsExternal: g.Extern,
			InitBytes:  g.InitBytes,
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
			fd := backend.FuncDecl{
				Sym:         reader.Pkg.Str(ex.Sym),
				ParamTypes:  ex.ParamTypes,
				ResultTypes: ex.ResultTypes,
				IsExternal:  true,
			}
			classifyFuncDecl(spec, unit.Types, &fd)
			unit.Decls = append(unit.Decls, fd)
		}
	}

	paramTypesBySym := make(map[string][]hir.TypeID)
	resultTypeBySym := make(map[string]hir.TypeID)

	var ovStmts []hir.Stmt
	var ovBySymID map[hir.StrID]bool
	if len(extra.stringOverrides) > 0 {
		ovBySymID = make(map[hir.StrID]bool, len(extra.stringOverrides))
		ovStmts = make([]hir.Stmt, 0, len(extra.stringOverrides))
		for _, ov := range extra.stringOverrides {
			ovBySymID[ov.SymID] = true
			ovStmts = append(ovStmts, hir.Stmt{
				Kind:   hir.StmtAssignAddr,
				Target: hir.Expr{Kind: hir.ExprGlobal, Type: ov.Type, ExtSym: ov.SymID},
				Expr:   hir.Expr{Kind: hir.ExprConstString, Type: ov.Type, StrVal: reader.Pkg.Intern(ov.Value)},
			})
		}
	}
	appliedOverrides := false

	var localNoEscape map[string]uint64
	if inlineIdx == nil {
		localNoEscape = computePackageNoEscapeMasks(reader, keepFuncs)
	}
	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		goName := reader.Pkg.Str(fs.Name)
		if fs.BuiltinOp != directive.BuiltinNone || fs.LinkNamespace == directive.LinkLLVM {
			continue
		}
		isExternal := (fs.Flags & hir.FlagHasBody) == 0
		if !isExternal && keepFuncs != nil && !keepFuncs[fs.ID] {
			isExternal = true
		}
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
			var maxAlign int64 = 1
			var ptrEnd int64
			hasPtr := false
			for ri, rt := range fs.ResultTypes {
				var fsz, fal int64 = 0, 1
				var fptr bool
				var fptrBytes int64
				if int(rt) < len(reader.Pkg.Types) {
					ftd := reader.Pkg.Types[rt]
					fsz = ftd.Size
					fal = ftd.Align
					fptr = ftd.HasPointers
					fptrBytes = ftd.PtrBytes
				}
				if fal <= 0 {
					fal = 1
				}
				if fal > maxAlign {
					maxAlign = fal
				}
				off = (off + fal - 1) &^ (fal - 1)
				fields[ri] = hir.FieldDesc{Type: rt, Offset: off}
				if fptr {
					hasPtr = true
					end := off + fptrBytes
					if fptrBytes <= 0 {
						end = off + fsz
					}
					if end > ptrEnd {
						ptrEnd = end
					}
				}
				off += fsz
			}
			tupID := hir.TypeID(len(reader.Pkg.Types))
			reader.Pkg.Types = append(reader.Pkg.Types, hir.TypeDesc{
				Kind:        hir.TypeTuple,
				Size:        (off + maxAlign - 1) &^ (maxAlign - 1),
				Align:       maxAlign,
				PtrBytes:    ptrEnd,
				HasPointers: hasPtr,
				Fields:      fields,
			})
			resultTypeBySym[sym] = tupID
		}

		fd := backend.FuncDecl{
			Sym:           sym,
			GoName:        goName,
			ParamTypes:    fs.ParamTypes,
			ResultTypes:   fs.ResultTypes,
			LinkNamespace: fs.LinkNamespace,
			VariadicC:     (fs.Flags & hir.FlagVariadicC) != 0,
			IsExternal:    isExternal,
			HasClosureEnv: len(fs.ParamNames) > 0 && reader.Pkg.Str(fs.ParamNames[0]) == ".env",
			NoInline:      (fs.Flags & hir.FlagNoInline) != 0,
		}
		classifyFuncDecl(spec, unit.Types, &fd)
		unit.Decls = append(unit.Decls, fd)

		if !isExternal {
			body, err := reader.DecodeBody(fs.ID)
			if err != nil {
				return nil, err
			}
			if (fs.Flags&hir.FlagIsInit) != 0 && len(prunedInitStmts) > 0 {
				filtered := make([]hir.Stmt, 0, len(body.Stmts)-len(prunedInitStmts))
				for si := range body.Stmts {
					if !prunedInitStmts[si] {
						filtered = append(filtered, body.Stmts[si])
					}
				}
				bodyCopy := *body
				bodyCopy.Stmts = filtered
				body = &bodyCopy
			}
			if (fs.Flags&hir.FlagIsInit) != 0 && len(ovStmts) > 0 {
				merged := make([]hir.Stmt, 0, len(ovStmts)+len(body.Stmts))
				merged = append(merged, ovStmts...)
				for si := range body.Stmts {
					st := &body.Stmts[si]
					if st.Kind == hir.StmtAssignAddr && st.Target.Kind == hir.ExprGlobal && ovBySymID[st.Target.ExtSym] && st.Expr.Kind == hir.ExprConstString {
						continue
					}
					merged = append(merged, *st)
				}
				bodyCopy := *body
				bodyCopy.Stmts = merged
				body = &bodyCopy
				appliedOverrides = true
			}
			mfn, err := mir.BuildFunc(reader.Pkg, fs, body, spec)
			if err != nil {
				return nil, err
			}
			mfn.Name = sym
			if err := mir.Verify(mfn); err != nil {
				return nil, fmt.Errorf("MIR verification failed for %s: %w", sym, err)
			}
			pOpts := pass.DefaultOptions(optLevel)
			pOpts.Pkg = reader.Pkg
			if inlineIdx != nil {
				pOpts.NoEscapeParamMask = inlineIdx.NoEscapeMask
			} else if len(localNoEscape) > 0 {
				pOpts.NoEscapeParamMask = func(sym string) uint64 { return localNoEscape[sym] }
			}
			if err := pass.RunFunc(mfn, reader.Pkg.Types, pOpts, nil); err != nil {
				return nil, fmt.Errorf("MIR pass failed for %s: %w", sym, err)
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

	if len(ovStmts) > 0 && !appliedOverrides {
		initSym := reader.Pkg.Path + ".init"
		initSig := &hir.FuncSummary{
			Name:  reader.Pkg.Intern("init"),
			Sym:   reader.Pkg.Intern(initSym),
			Flags: hir.FlagHasBody | hir.FlagIsInit,
		}
		initBody := &hir.FuncBody{Stmts: ovStmts}
		mfn, err := mir.BuildFunc(reader.Pkg, initSig, initBody, spec)
		if err != nil {
			return nil, err
		}
		mfn.Name = initSym
		if err := mir.Verify(mfn); err != nil {
			return nil, fmt.Errorf("MIR verification failed for %s: %w", initSym, err)
		}
		pOpts := pass.DefaultOptions(optLevel)
		pOpts.Pkg = reader.Pkg
		if err := pass.RunFunc(mfn, reader.Pkg.Types, pOpts, nil); err != nil {
			return nil, fmt.Errorf("MIR pass failed for %s: %w", initSym, err)
		}
		fd := backend.FuncDecl{
			Sym:    initSym,
			GoName: "init",
		}
		classifyFuncDecl(spec, unit.Types, &fd)
		unit.Decls = append(unit.Decls, fd)
		unit.Funcs = append(unit.Funcs, mfn)
		if synthMain {
			unit.InitSyms = append(unit.InitSyms, initSym)
		}
	}
	unit.Strings = reader.Pkg.Strings

	// Stage M22 (ADR-07): MIR-level Function Multi-Versioning (FMV).
	// Outlines CPU-feature-guarded SIMD subgraphs into sibling functions with explicit
	// LLVM "target-features" attributes + NoInline (zero LLVM IR reverse-engineering).
	if fmvClones := pass.RunUnitFMV(unit.Funcs, reader.Pkg, spec, nil); len(fmvClones) > 0 {
		for _, cf := range fmvClones {
			unit.Funcs = append(unit.Funcs, cf)
			fd := backend.FuncDecl{
				Sym:            cf.Name,
				GoName:         cf.Name,
				ParamTypes:     cf.ParamTypes,
				ResultTypes:    cf.ResultTypes,
				NoInline:       cf.NoInline,
				TargetFeatures: cf.TargetFeatures,
			}
			classifyFuncDecl(spec, reader.Pkg.Types, &fd)
			unit.Decls = append(unit.Decls, fd)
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
	} else if !synthMain && reader.Pkg.Name == "main" {
		pkgMain := reader.Pkg.Path + ".main"
		if coroAnalysis.IsAsync(pkgMain) {
			if _, ok := loweredMap[pkgMain]; ok {
				unit.EntryMainIsCoro = true
			}
		}
	}

	if optLevel > 0 && synthMain && unit.EntryMain != "" {
		roots := make([]string, 0, 1+len(unit.InitSyms))
		roots = append(roots, unit.EntryMain)
		roots = append(roots, unit.InitSyms...)
		for _, vt := range unit.VTables {
			roots = append(roots, vt.Methods...)
			roots = append(roots, vt.AllMethodSyms...)
			for _, ds := range vt.AllMethodDirectSyms {
				if ds != "" {
					roots = append(roots, ds)
				}
			}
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

	if optLevel >= 2 && inlineIdx != nil && reader.Pkg.Path != "runtime" {
		importCrossPkgInlines(unit, reader.Pkg.Path, inlineIdx, spec, optLevel)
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
	for _, lf := range loweredMap {
		if lf.Layout != nil && lf.Layout.UintptrEscapes && int(lf.Layout.StructTypeID) < len(unit.TypeGC) {
			var bm uint64
			if len(lf.Layout.PtrBitmap) > 0 {
				bm = lf.Layout.PtrBitmap[0]
			}
			unit.TypeGC[lf.Layout.StructTypeID] = backend.TypeGCInfo{
				PtrData: lf.Layout.PtrData,
				Bitmap:  bm,
			}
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

func compileLLGoFiles(pkgDir string, spec *directive.FilesSpec, targetFP, cacheDir, tmpDir string) ([]string, error) {
	extraFlags, err := native.ExpandFlags(spec.CFlags)
	if err != nil {
		return nil, err
	}
	var nativeCache string
	if cacheDir != "" {
		nativeCache = filepath.Join(cacheDir, "native")
	}
	objs := make([]string, 0, len(spec.Files))
	for _, rel := range spec.Files {
		srcPath := filepath.Join(pkgDir, filepath.FromSlash(rel))
		obj, _, err := native.CompileUnit(native.CompileRequest{
			WorkDir:    pkgDir,
			SourcePath: srcPath,
			Flags:      extraFlags,
			TargetFP:   targetFP,
			CacheDir:   nativeCache,
			TempDir:    tmpDir,
		})
		if err != nil {
			return nil, err
		}
		objs = append(objs, obj)
	}
	return objs, nil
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

func linkObjectsForTarget(spec *target.Spec, cacheDir string, objs []string, runtimeC string, extraLibs []string, outputPath string) error {
	if spec != nil && spec.GOOS == "darwin" && (spec.GOARCH == "arm64" || spec.GOARCH == "amd64") {
		if runtimeC == "" || strings.HasSuffix(runtimeC, ".o") || strings.HasSuffix(runtimeC, ".a") {
			if tried, err := tryDirectDarwinLink(spec.GOARCH, cacheDir, objs, runtimeC, extraLibs, outputPath); tried {
				return err
			}
		}
	}
	return linkObjects(objs, runtimeC, extraLibs, outputPath)
}

func resolveDarwinSDK(cacheDir string) string {
	// Zero-subprocess fast path: check standard CLT SDK location via os.Stat.
	const cltSDK = "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
	if st, err := os.Stat(cltSDK); err == nil && st.IsDir() {
		return cltSDK
	}
	if cacheDir != "" {
		p := filepath.Join(cacheDir, "darwin_sdk.txt")
		if data, err := os.ReadFile(p); err == nil {
			sdk := strings.TrimSpace(string(data))
			if sdk != "" {
				if st, err := os.Stat(sdk); err == nil && st.IsDir() {
					return sdk
				}
			}
		}
	}
	out, err := exec.Command("xcrun", "--show-sdk-path").Output()
	if err != nil {
		return ""
	}
	sdk := strings.TrimSpace(string(out))
	if sdk != "" && cacheDir != "" {
		_ = os.WriteFile(filepath.Join(cacheDir, "darwin_sdk.txt"), []byte(sdk+"\n"), 0o644)
	}
	return sdk
}

func tryDirectDarwinLink(goarch, cacheDir string, objs []string, runtimeObj string, extraLibs []string, outputPath string) (bool, error) {
	sdk := resolveDarwinSDK(cacheDir)
	if sdk == "" {
		return false, nil
	}
	if _, err := os.Stat("/usr/bin/ld"); err != nil {
		return false, nil
	}
	ldArch := "arm64"
	if goarch == "amd64" {
		ldArch = "x86_64"
	}
	args := []string{
		"-arch", ldArch,
		"-platform_version", "macos", "14.0.0", "14.0.0",
		"-syslibroot", sdk,
	}
	// Translate pure linker flags; fall back to clang if any compiler-only flag appears.
	for i := 0; i < len(extraLibs); i++ {
		f := extraLibs[i]
		if f == "" || f == "-lm" || f == "-lpthread" || f == "-ldl" {
			continue // Re-exported by libSystem on macOS.
		}
		if f == "-framework" && i+1 < len(extraLibs) {
			args = append(args, "-framework", extraLibs[i+1])
			i++
			continue
		}
		if strings.HasPrefix(f, "-Wl,") {
			parts := strings.Split(strings.TrimPrefix(f, "-Wl,"), ",")
			args = append(args, parts...)
			continue
		}
		if strings.HasPrefix(f, "-l") || strings.HasPrefix(f, "-L") || strings.HasPrefix(f, "-F") ||
			strings.HasSuffix(f, ".o") || strings.HasSuffix(f, ".a") || strings.HasSuffix(f, ".dylib") {
			args = append(args, f)
			continue
		}
		// Unrecognized compiler driver flag (e.g. -fsanitize, -stdlib): fall back to clang.
		return false, nil
	}
	args = append(args, objs...)
	if runtimeObj != "" {
		args = append(args, runtimeObj)
	}
	args = append(args, "-lSystem", "-o", outputPath)
	cmd := exec.Command("/usr/bin/ld", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return true, fmt.Errorf("driver: link failed: %v\n%s", err, string(out))
	}
	return true, nil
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
	pf      *PackageFiles
	spec    *target.Spec
	apiKey  string
	typeKey string
	once    sync.Once
	pkg     *types2.Package
	cp      *frontend.CheckedPackage
	err     error
}

type mapImporter struct {
	mu         sync.RWMutex
	pkgs       map[string]*types2.Package
	asts       map[string]*frontend.CheckedPackage
	lazyByPath map[string]*lazyPkg
	forceAST   map[string]bool
	exp        *exportcache.Store
	targetFP   string
}

func newMapImporter(exp *exportcache.Store, targetFP string) *mapImporter {
	return &mapImporter{
		pkgs:       make(map[string]*types2.Package),
		asts:       make(map[string]*frontend.CheckedPackage),
		lazyByPath: make(map[string]*lazyPkg),
		exp:        exp,
		targetFP:   targetFP,
	}
}

func (m *mapImporter) registerLazy(pf *PackageFiles, spec *target.Spec, apiKey, typeKey string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if apiKey == "" {
		apiKey = computeAPIKey(pf, m.targetFP)
	}
	if prev, ok := m.lazyByPath[pf.ImportPath]; ok && prev.typeKey == typeKey && prev.apiKey == apiKey {
		return
	}
	m.lazyByPath[pf.ImportPath] = &lazyPkg{pf: pf, spec: spec, apiKey: apiKey, typeKey: typeKey}
}

func (m *mapImporter) hasAST(path string) bool {
	m.mu.RLock()
	cp := m.asts[path]
	m.mu.RUnlock()
	return cp != nil
}

func computeTypeKeys(pkgs []*PackageFiles, targetFP string) map[string]string {
	keys := make(map[string]string, len(pkgs))
	for _, pf := range pkgs {
		h := sha256.New()
		fmt.Fprintf(h, "bexp-v2\n%s\n%s\n%s\n", pf.ImportPath, targetFP, pf.GoVersion)
		if len(pf.Sources) == 0 && len(pf.GoDigests) > 0 {
			for _, d := range pf.GoDigests {
				fmt.Fprintf(h, "src:%s=%s\n", d.Name, d.Sha8)
			}
		} else {
			for _, sf := range pf.Sources {
				sh := sha256.Sum256([]byte(sf.Src))
				fmt.Fprintf(h, "src:%s=%x\n", filepath.Base(sf.Name), sh[:8])
			}
		}
		for _, dep := range pf.Imports {
			if dk, ok := keys[dep]; ok {
				fmt.Fprintf(h, "dep:%s=%s\n", dep, dk)
			}
		}
		keys[pf.ImportPath] = hex.EncodeToString(h.Sum(nil))[:20]
	}
	return keys
}

func collectGenericDeps(cp *frontend.CheckedPackage, out map[string]bool) {
	if cp == nil || cp.Info == nil || cp.Pkg == nil {
		return
	}
	selfPath := cp.Pkg.Path()
	add := func(p *types2.Package) {
		if p == nil || p.Path() == "" || p.Path() == selfPath || p.Path() == "unsafe" {
			return
		}
		out[p.Path()] = true
	}
	for id := range cp.Info.Instances {
		if obj := cp.Info.Uses[id]; obj != nil {
			add(obj.Pkg())
		}
	}
	for _, sel := range cp.Info.Selections {
		if sel == nil {
			continue
		}
		if fn, ok := sel.Obj().(*types2.Func); ok {
			if fn.Origin() != fn {
				add(fn.Pkg())
				continue
			}
			if sig, ok := fn.Type().(*types2.Signature); ok && (sig.TypeParams().Len() > 0 || sig.RecvTypeParams().Len() > 0) {
				add(fn.Pkg())
				continue
			}
			rt := types2.Unalias(sel.Recv())
			if ptr, ok := rt.(*types2.Pointer); ok {
				rt = types2.Unalias(ptr.Elem())
			}
			if named, ok := rt.(*types2.Named); ok && named.TypeArgs().Len() > 0 {
				add(fn.Pkg())
			}
		}
	}
	for _, obj := range cp.Info.Uses {
		if fn, ok := obj.(*types2.Func); ok {
			if fn.Origin() != fn {
				add(fn.Pkg())
				continue
			}
			if sig, ok := fn.Type().(*types2.Signature); ok && (sig.TypeParams().Len() > 0 || sig.RecvTypeParams().Len() > 0) {
				add(fn.Pkg())
			}
		}
	}
	for _, tv := range cp.Info.Types {
		if tv.Type == nil {
			continue
		}
		rt := types2.Unalias(tv.Type)
		if ptr, ok := rt.(*types2.Pointer); ok {
			rt = types2.Unalias(ptr.Elem())
		}
		if named, ok := rt.(*types2.Named); ok && named.TypeArgs().Len() > 0 && named.NumMethods() > 0 && named.Obj() != nil {
			add(named.Obj().Pkg())
		}
	}
}

// ensureGenericASTs verifies that every cross-package generic function or
// instantiated generic method (transitively!) referenced by cp has its checked
// AST available for HIR monomorphization. When binary export was used for any
// package in that transitive generic closure, only those specific generic
// dependencies are re-checked from API stubs in a consistent importer so
// pointer identity across *types2.Package objects matches.
func ensureGenericASTs(
	pf *PackageFiles,
	cp *frontend.CheckedPackage,
	pkgs []*PackageFiles,
	typeKeys map[string]string,
	targetFP string,
	spec *target.Spec,
	expStore *exportcache.Store,
	imp *mapImporter,
) (*frontend.CheckedPackage, map[string]*frontend.CheckedPackage) {
	// Walk the transitive closure of generic deps starting from cp using any
	// ASTs already present in imp.
	allGeneric := make(map[string]bool)
	queue := make([]string, 0, 8)
	enqueueFrom := func(srcCP *frontend.CheckedPackage) {
		tmp := make(map[string]bool)
		collectGenericDeps(srcCP, tmp)
		for p := range tmp {
			if !allGeneric[p] {
				allGeneric[p] = true
				queue = append(queue, p)
			}
		}
	}
	enqueueFrom(cp)
	hasMissing := false
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		imp.mu.RLock()
		depCP := imp.asts[p]
		imp.mu.RUnlock()
		if depCP == nil {
			hasMissing = true
		} else {
			enqueueFrom(depCP)
		}
	}
	if !hasMissing {
		return cp, imp.snapshotASTs()
	}
	forceAST := make(map[string]bool, len(allGeneric)+4)
	for p := range allGeneric {
		forceAST[p] = true
	}
	curCP := cp
	curImp := imp
	for iter := 0; iter < 6; iter++ {
		if err := pf.EnsureSources(); err != nil {
			return curCP, curImp.snapshotASTs()
		}
		reImp := newMapImporter(expStore, targetFP)
		reImp.forceAST = make(map[string]bool, len(forceAST))
		for p := range forceAST {
			reImp.forceAST[p] = true
		}
		for _, depPF := range pkgs {
			if depPF.ImportPath == pf.ImportPath {
				continue
			}
			reImp.registerLazy(depPF, spec, computeAPIKey(depPF, targetFP), typeKeys[depPF.ImportPath])
		}
		newCP, err := frontend.ParseAndCheck(frontend.Config{
			PkgPath:   pf.ImportPath,
			PkgDir:    pf.Dir,
			GoVersion: pf.GoVersion,
			Target:    spec,
			Importer:  reImp,
		}, pf.Sources)
		if err != nil {
			return curCP, curImp.snapshotASTs()
		}
		curCP = newCP
		curImp = reImp
		nextDeps := make(map[string]bool)
		collectGenericDeps(curCP, nextDeps)
		for _, depCP := range curImp.snapshotASTs() {
			collectGenericDeps(depCP, nextDeps)
		}
		added := false
		for p := range nextDeps {
			if !forceAST[p] {
				forceAST[p] = true
				added = true
			}
		}
		if !added {
			break
		}
	}
	return curCP, curImp.snapshotASTs()
}

func (m *mapImporter) putChecked(path string, cp *frontend.CheckedPackage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pkgs[path] = cp.Pkg
	m.asts[path] = cp
}

func (m *mapImporter) snapshotASTs() map[string]*frontend.CheckedPackage {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make(map[string]*frontend.CheckedPackage, len(m.asts))
	for k, v := range m.asts {
		cp[k] = v
	}
	return cp
}

func (m *mapImporter) snapshotPkgs() map[string]*types2.Package {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make(map[string]*types2.Package, len(m.pkgs))
	for k, v := range m.pkgs {
		cp[k] = v
	}
	return cp
}

func (m *mapImporter) loadedPaths() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.pkgs))
	for k := range m.pkgs {
		out = append(out, k)
	}
	return out
}

func computeAPIKey(pf *PackageFiles, targetFP string) string {
	h := sha256.New()
	fmt.Fprintf(h, "api-v3\n%s\n%s\n%s\n", pf.ImportPath, targetFP, pf.GoVersion)
	if len(pf.Sources) == 0 && len(pf.GoDigests) > 0 {
		for _, d := range pf.GoDigests {
			fmt.Fprintf(h, "%s:%s\n", d.Name, d.Sha8)
		}
	} else {
		for _, sf := range pf.Sources {
			sh := sha256.Sum256([]byte(sf.Src))
			fmt.Fprintf(h, "%s:%x\n", filepath.Base(sf.Name), sh[:8])
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:20]
}

func (m *mapImporter) Import(path string) (*types2.Package, error) {
	if path == "unsafe" {
		return types2.Unsafe, nil
	}
	m.mu.RLock()
	if p, ok := m.pkgs[path]; ok {
		m.mu.RUnlock()
		return p, nil
	}
	lp := m.lazyByPath[path]
	m.mu.RUnlock()
	if lp == nil {
		return nil, fmt.Errorf("package %q not compiled yet", path)
	}

	lp.once.Do(func() {
		// Fastest path: binary *types2.Package export data (zero syntax.Parse / types2.Check).
		if m.exp != nil && lp.typeKey != "" && !m.forceAST[lp.pf.ImportPath] {
			if blob, ok := m.exp.GetBinaryExport(lp.typeKey); ok {
				if pkg, derr := exportcache.DecodePackage(blob, m, m.prefetchImports); derr == nil && pkg != nil {
					lp.pkg = pkg
					return
				} else if os.Getenv("LLGO2_PROFILE") != "" {
					fmt.Fprintf(os.Stderr, "[llgo2-profile] bexp-fallback %s: %v\n", lp.pf.ImportPath, derr)
				}
			}
		}
		// Fast path: try body-stripped API sources from exportcache!
		if m.exp != nil {
			apiSrcs, ok := m.exp.GetAPI(lp.apiKey)
			if !ok {
				if err := lp.pf.EnsureSources(); err == nil {
					apiSrcs = m.exp.PutAPI(lp.apiKey, lp.pf.Sources)
				}
			}
			if len(apiSrcs) > 0 {
				m.prefetchImports(extractImportsFast(apiSrcs))
				cp, err := frontend.ParseAndCheck(frontend.Config{
					PkgPath:                  lp.pf.ImportPath,
					GoVersion:                lp.pf.GoVersion,
					Target:                   lp.spec,
					Importer:                 m,
					DisableUnusedImportCheck: true,
				}, apiSrcs)
				if err == nil {
					lp.pkg = cp.Pkg
					lp.cp = cp
					if lp.typeKey != "" {
						m.exp.PutBinaryExport(lp.typeKey, cp.Pkg)
					}
					return
				}
				if os.Getenv("LLGO2_PROFILE") != "" {
					fmt.Fprintf(os.Stderr, "[llgo2-profile] api-fallback %s: %v\n", lp.pf.ImportPath, err)
				}
			}
		}
		// Fallback to full sources if stripped API could not be typechecked.
		if err := lp.pf.EnsureSources(); err != nil {
			lp.err = err
			return
		}
		m.prefetchImports(lp.pf.Imports)
		cp, err := frontend.ParseAndCheck(frontend.Config{
			PkgPath:   lp.pf.ImportPath,
			GoVersion: lp.pf.GoVersion,
			Target:    lp.spec,
			Importer:  m,
		}, lp.pf.Sources)
		if err != nil {
			lp.err = err
			return
		}
		lp.pkg = cp.Pkg
		lp.cp = cp
		if m.exp != nil && lp.typeKey != "" {
			m.exp.PutBinaryExport(lp.typeKey, cp.Pkg)
		}
	})
	if lp.err != nil {
		return nil, lp.err
	}
	m.mu.Lock()
	m.pkgs[path] = lp.pkg
	if lp.cp != nil {
		m.asts[path] = lp.cp
	}
	m.mu.Unlock()
	return lp.pkg, nil
}

// prefetchImports resolves multiple direct imports concurrently across CPU cores.
// Because Go package imports form a strict DAG and each lazyPkg uses sync.Once,
// parallel prefetch is race-free, deadlock-free, and only touches packages actually
// referenced by stripped API stubs.
func (m *mapImporter) prefetchImports(imports []string) {
	if len(imports) < 2 {
		return
	}
	var wg sync.WaitGroup
	for _, dep := range imports {
		if dep == "unsafe" || dep == "C" {
			continue
		}
		m.mu.RLock()
		_, done := m.pkgs[dep]
		_, hasLazy := m.lazyByPath[dep]
		m.mu.RUnlock()
		if done || !hasLazy {
			continue
		}
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			_, _ = m.Import(p)
		}(dep)
	}
	wg.Wait()
}

func buildStdlibRuntimeHooksObj(llComp backend.LLCompiler, spec *target.Spec, opts backend.Options, tmpDir string) (string, error) {
	if spec == nil || spec.GoWordSize != 8 {
		return "", nil
	}
	const hooksIR = `
%llgo2.slice = type { ptr, i64, i64 }

declare i32 @__llgo2_sysctl_i32(ptr, i64, ptr)
declare i32 @__llgo2_sysctl_bytes(ptr, i64, ptr, i64)
declare void @__llgo2_make_nozero(ptr, i64)
declare void @"internal/cpu.Initialize"({ ptr, i64 })

define weak void @"internal/cpu.__llgo2_init"() {
entry:
  call void @"internal/cpu.Initialize"({ ptr, i64 } zeroinitializer)
  ret void
}

define weak { i32, i32 } @"internal/cpu.sysctlbynameInt32"(%llgo2.slice %name) {
entry:
  %val = alloca i32, align 4
  store i32 0, ptr %val, align 4
  %np = extractvalue %llgo2.slice %name, 0
  %nl = extractvalue %llgo2.slice %name, 1
  %rc = call i32 @__llgo2_sysctl_i32(ptr %np, i64 %nl, ptr %val)
  %v = load i32, ptr %val, align 4
  %r0 = insertvalue { i32, i32 } undef, i32 %rc, 0
  %r1 = insertvalue { i32, i32 } %r0, i32 %v, 1
  ret { i32, i32 } %r1
}

define weak i32 @"internal/cpu.sysctlbynameBytes"(%llgo2.slice %name, %llgo2.slice %out) {
entry:
  %np = extractvalue %llgo2.slice %name, 0
  %nl = extractvalue %llgo2.slice %name, 1
  %op = extractvalue %llgo2.slice %out, 0
  %ol = extractvalue %llgo2.slice %out, 1
  %rc = call i32 @__llgo2_sysctl_bytes(ptr %np, i64 %nl, ptr %op, i64 %ol)
  ret i32 %rc
}

define weak %llgo2.slice @"internal/bytealg.MakeNoZero"(i64 %n) {
entry:
  %tmp = alloca %llgo2.slice, align 8
  call void @__llgo2_make_nozero(ptr %tmp, i64 %n)
  %res = load %llgo2.slice, ptr %tmp, align 8
  ret %llgo2.slice %res
}
`
	o := opts
	o.EmitObject = true
	res, err := llComp.CompileLL(hooksIR, o)
	if err != nil {
		return "", err
	}
	p := filepath.Join(tmpDir, "rt_hooks.o")
	if err := os.WriteFile(p, res.Object, 0o644); err != nil {
		return "", err
	}
	return p, nil
}

// extractDarwinFrameworks scans Go source files for //go:cgo_import_dynamic
// directives referencing macOS system frameworks and returns deduplicated
// `-framework <Name>` linker flags (e.g. CoreFoundation, Security for crypto/x509).
func extractDarwinFrameworks(sources []frontend.SourceFile) []string {
	seen := make(map[string]bool)
	var flags []string
	const marker = ".framework/"
	for _, sf := range sources {
		if !strings.Contains(sf.Src, "cgo_import_dynamic") || !strings.Contains(sf.Src, marker) {
			continue
		}
		for _, line := range strings.Split(sf.Src, "\n") {
			if !strings.Contains(line, "cgo_import_dynamic") {
				continue
			}
			idx := strings.Index(line, marker)
			if idx <= 0 {
				continue
			}
			slash := strings.LastIndexByte(line[:idx], '/')
			if slash < 0 || slash+1 >= idx {
				continue
			}
			fw := line[slash+1 : idx]
			if fw != "" && !seen[fw] {
				seen[fw] = true
				flags = append(flags, "-framework", fw)
			}
		}
	}
	return flags
}

// lexicalReadyPackageOrder returns pkgs ordered in Go 1.21+ lexical ready order
// (Kahn's topological sort breaking ties by lexicographically smallest import path,
// with runtime and its transitive dependencies initialized first as in Go runtime.main).
func lexicalReadyPackageOrder(pkgs []*PackageFiles) []*PackageFiles {
	if len(pkgs) <= 1 {
		return pkgs
	}
	byPath := make(map[string]*PackageFiles, len(pkgs))
	for _, pf := range pkgs {
		byPath[pf.ImportPath] = pf
	}
	// Mark runtime and its transitive dependencies so runtime always initializes first.
	rtDep := make(map[string]bool)
	var markRT func(p string)
	markRT = func(p string) {
		if rtDep[p] {
			return
		}
		pf, ok := byPath[p]
		if !ok {
			return
		}
		rtDep[p] = true
		for _, imp := range pf.Imports {
			markRT(imp)
		}
	}
	markRT("runtime")

	inDeg := make(map[string]int, len(pkgs))
	dependents := make(map[string][]string, len(pkgs))
	for _, pf := range pkgs {
		seen := make(map[string]bool, len(pf.Imports))
		for _, imp := range pf.Imports {
			if imp == pf.ImportPath || seen[imp] {
				continue
			}
			if _, ok := byPath[imp]; !ok {
				continue
			}
			seen[imp] = true
			inDeg[pf.ImportPath]++
			dependents[imp] = append(dependents[imp], pf.ImportPath)
		}
	}
	var ready []string
	for _, pf := range pkgs {
		if inDeg[pf.ImportPath] == 0 {
			ready = append(ready, pf.ImportPath)
		}
	}
	lessReady := func(a, b string) bool {
		if rtDep[a] != rtDep[b] {
			return rtDep[a]
		}
		return a < b
	}
	out := make([]*PackageFiles, 0, len(pkgs))
	emitted := make(map[string]bool, len(pkgs))
	for len(ready) > 0 {
		bestIdx := 0
		for i := 1; i < len(ready); i++ {
			if lessReady(ready[i], ready[bestIdx]) {
				bestIdx = i
			}
		}
		cur := ready[bestIdx]
		ready = append(ready[:bestIdx], ready[bestIdx+1:]...)
		emitted[cur] = true
		out = append(out, byPath[cur])
		for _, dep := range dependents[cur] {
			inDeg[dep]--
			if inDeg[dep] == 0 {
				ready = append(ready, dep)
			}
		}
	}
	if len(out) < len(pkgs) {
		for _, pf := range pkgs {
			if !emitted[pf.ImportPath] {
				out = append(out, pf)
			}
		}
	}
	return out
}

// extractAsmGlobalDefs scans Plan 9 assembly files in a package for GLOBL symbol
// definitions (e.g. `GLOBL ·smallIntAsm(SB),RODATA,$8`) and returns the canonical
// Go package-qualified symbol names so the Go compiler emits `extern` references
// instead of duplicate zero-initialized definitions.
func extractAsmGlobalDefs(pkgPath string, asmFiles []frontend.SourceFile) map[string]bool {
	var out map[string]bool
	for _, af := range asmFiles {
		lines := strings.Split(af.Src, "\n")
		for _, raw := range lines {
			line := strings.TrimSpace(raw)
			if !strings.HasPrefix(line, "GLOBL ") && !strings.HasPrefix(line, "GLOBL\t") {
				continue
			}
			rest := strings.TrimSpace(line[len("GLOBL"):])
			sbIdx := strings.Index(rest, "(SB)")
			if sbIdx <= 0 {
				continue
			}
			sym := strings.TrimSpace(rest[:sbIdx])
			if strings.HasPrefix(sym, "·") {
				sym = pkgPath + "." + strings.TrimPrefix(sym, "·")
			} else if strings.HasPrefix(sym, "\u00b7") {
				sym = pkgPath + "." + strings.TrimPrefix(sym, "\u00b7")
			} else {
				sym = strings.ReplaceAll(sym, "·", ".")
			}
			if sym != "" {
				if out == nil {
					out = make(map[string]bool)
				}
				out[sym] = true
			}
		}
	}
	return out
}
