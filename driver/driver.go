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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/obj"
	"github.com/xgo-dev/llgo2/driver/builddag"
	"github.com/xgo-dev/llgo2/driver/cgo"
	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/driver/firmware"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/target"
)

// CompileRequest describes a single-package compilation job for the SDK.
type CompileRequest struct {
	PkgPath         string
	GoVersion       string
	Target          *target.Spec
	Sources         []frontend.SourceFile
	Importer        types2.Importer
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
	ModuleDir         string
	EntryPkg          string   // e.g. "." or "./cmd/app"
	EntryFiles        []string // Optional explicit .go files (e.g. `llgo2 build a.go b.go`)
	GOROOT            string
	Target            *target.Spec
	Backend           backend.Backend
	Opts              backend.Options
	CacheDir          string
	Overlay           map[string]string
	ExtraPkgs         map[string]*PackageFiles // Optional in-memory package overrides (used by TestModule)
	RuntimeC          string
	OutputPath        string
	CompileOnly       bool   // Compile all packages to object files without linking
	ModFile           string // Optional explicit go.mod path (-modfile)
	ModMode           string // Optional -mod mode ("readonly", "vendor", "mod")
	BuildMode         string // "", "default", "exe", "c-archive", "c-shared"
	ForceRebuild      bool   // -a: bypass build cache lookups
	VerbosePkgs       bool   // -v: print compiled package import paths
	forceRuntime      bool   // Internal retry flag when HIR needs GOROOT runtime builtins
	ExtraLibs         []string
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

func compilePackageWithMeta(req CompileRequest) (*backend.Result, *ProgramFacts, error) {
	if req.Backend == nil {
		return nil, nil, fmt.Errorf("driver: Backend is required")
	}
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   req.PkgPath,
		GoVersion: req.GoVersion,
		Target:    req.Target,
		Importer:  req.Importer,
	}, req.Sources)
	if err != nil {
		return nil, nil, err
	}

	hirPkg := hir.Build(cp)
	blob, err := hir.Encode(hirPkg)
	if err != nil {
		return nil, nil, err
	}
	reader, err := hir.Open(blob)
	if err != nil {
		return nil, nil, err
	}
	facts := &ProgramFacts{
		HasCCallback: pkgHasHIRCCallback(reader.Pkg, nil),
	}
	unit, err := buildBackendUnit(reader, req.Target, unitBuildConfig{
		synthMain: true,
		optLevel:  int(req.Opts.OptLevel),
		debugInfo: req.Opts.DebugInfo,
		facts:     facts,
	})
	if err != nil {
		return nil, nil, err
	}
	res, err := req.Backend.CompileUnit(unit, req.Opts)
	return res, facts, err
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
	res, facts, err := compilePackageWithMeta(req)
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
	if err := linkObjectsForTarget(req.Target, "", []string{objPath}, req.RuntimeC, req.ExtraLibs, req.OutputPath, facts.HasCCallback); err != nil {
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
	mod, entryPkg, err := resolveModuleForBuild(req)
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

	isFreestandingTarget := req.Target != nil && (req.Target.IsWasm() || req.Target.Embedded)
	ltoLinker, hasLTOLinker := req.Backend.(backend.LTOLinker)
	if capCheck, ok := req.Backend.(interface{ SupportsThinLTO(*target.Spec) bool }); ok && !capCheck.SupportsThinLTO(req.Target) {
		hasLTOLinker = false
	}
	useKBCThinLTO := false
	if kbcLTO, ok := req.Backend.(backend.KBCThinLTOLinker); ok && kbcLTO.UsesKBCThinLTO() {
		useKBCThinLTO = true
	}
	useLTO := req.Opts.EnableLTO && !isFreestandingTarget && hasLTOLinker && !req.CompileOnly && req.Opts.Sanitizer == ""
	enableClangLTO := req.Opts.EnableLTO && !useKBCThinLTO

	// Preprocess packages importing "C" and compile sibling native sources.
	cgoObjsByPath := make(map[string][]string)
	cgoFlagsByPath := make(map[string][]string)
	cgoReqsByPath := make(map[string]cgo.Request)
	var preCgoHasCCallback bool
	pkgs, preCgoHasCCallback, err = preprocessCgoGraph(loader, pkgs, req, tmpDir, enableClangLTO, cgoObjsByPath, cgoFlagsByPath, cgoReqsByPath)
	if err != nil {
		return nil, err
	}
	tCgo := time.Now()

	targetFP := req.Target.Fingerprint()
	if req.Opts.DebugInfo {
		targetFP += ":g"
	}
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
	wantRuntimeLTO := useLTO && !useKBCThinLTO && req.Opts.PGOGenDir == ""
	rtCh := make(chan rtRes, 1)
	if req.RuntimeC != "" && !req.CompileOnly {
		go func() {
			rtKey := fmt.Sprintf("%s|%s|%d|%v|%s", req.RuntimeC, targetFP, req.Opts.OptLevel, wantRuntimeLTO, req.Opts.Sanitizer)
			rtObj, bcs, rerr := req.Session.DoRuntime(rtKey, func() (string, []string, error) {
				if wantRuntimeLTO {
					bcs, coldArc, err := cache.GetOrCompileRuntimeThinLTO(req.RuntimeC, req.Target, targetFP, req.Opts.OptLevel, tmpDir)
					return coldArc, bcs, err
				}
				rtObj, err := cache.GetOrCompileRuntimeForTargetWithSanitizer(req.RuntimeC, req.Target, targetFP, req.Opts.OptLevel, req.Opts.Sanitizer, tmpDir)
				return rtObj, nil, err
			})
			rtCh <- rtRes{obj: rtObj, bcPaths: bcs, err: rerr}
		}()
	} else {
		rtCh <- rtRes{}
	}

	typeKeys := computeTypeKeys(pkgs, targetFP)
	pkgByPath := make(map[string]*PackageFiles, len(pkgs))
	pkgIdxByPath := make(map[string]int, len(pkgs))
	dagNodes := make([]builddag.Node, len(pkgs))
	for idx, pf := range pkgs {
		pkgByPath[pf.ImportPath] = pf
		pkgIdxByPath[pf.ImportPath] = idx
		dagNodes[idx] = builddag.Node{ID: pf.ImportPath, Deps: pf.Imports}
	}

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
	phase1Workers := resolveWorkerBudget(req.Session, 0)

	// Phase 1: Parallel Frontend + Unified HIR DAG.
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

		needDeps := collectReferencedPkgPaths(pf.Imports, hirCP, astSnap)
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
	depHIRs = nil
	stateMu.Unlock()
	imp.clearASTs()
	for _, pf := range pkgs {
		if pf == nil || pf.HasAsmFiles() {
			continue
		}
		cachePkgDarwinFrameworks(pf, req.Target)
		pf.Sources = nil
	}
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

	// Phase 2: Compute single immutable whole-program ProgramFacts, objKeys,
	// cache lookup table, and scoped cross-package inline index.
	plan := computeProgramFacts(
		req, cache, pkgs, pkgByPath, actionIDs, hirReaders, usedDepsByPath,
		ensureHIR, ensureAllHIR, targetFP, entryPath,
		preCgoHasCCallback, isFreestandingTarget, useLTO, embedNativePCLN,
	)
	facts := plan.facts

	// Rare soundness fallback: cross-package named func type passed to C linkname
	// was only resolved in HIR; re-emit fenced CGo objects for sibling packages.
	if facts.HasCCallback && !preCgoHasCCallback && len(cgoReqsByPath) > 0 {
		for impPath, creq := range cgoReqsByPath {
			creq.EnableFence = true
			cres, cerr := cgo.Process(creq)
			if cerr != nil {
				return stats, fmt.Errorf("package %s: %w", impPath, cerr)
			}
			cgoObjsByPath[impPath] = cres.ObjFiles
		}
	}

	// Release Phase-1 ASTs / sources for packages without uncached Plan 9 asm.
	asmState := &asmCompileState{checked: checkedByPath, imp: imp}
	for _, n := range plan.codegenNodes {
		pf := pkgByPath[n.ID]
		needUncachedAsm := false
		if pf != nil && pf.HasAsmFiles() {
			asmKey := actionIDs[n.ID] + facts.ModeKeySuffix
			if cache == nil || len(cache.LookupAsm(asmKey)) == 0 {
				needUncachedAsm = true
			}
		}
		if needUncachedAsm {
			asmState.remaining++
		} else {
			delete(asmState.checked, n.ID)
			if pf != nil {
				cachePkgDarwinFrameworks(pf, req.Target)
				pf.Sources = nil
			}
		}
	}
	if asmState.remaining == 0 {
		asmState.checked = nil
		asmState.imp = nil
	}
	checkedByPath = nil
	imp = nil

	tReach := time.Now()
	dumpSelfMemProf("p2_reach")

	// Phase 3: Parallel MIR -> Backend Codegen DAG (LPT-ordered).
	cgWorkers := resolveWorkerBudget(req.Session, 12)
	llvmSem := make(chan struct{}, cgWorkers)
	mirSem := make(chan struct{}, cgWorkers)
	if req.Session != nil && req.Session.Sem != nil {
		llvmSem = req.Session.Sem
		if req.Session.MIRSem != nil {
			mirSem = req.Session.MIRSem
		}
	}
	outs := make([]pkgBuildOut, len(pkgs))
	for idx, pf := range pkgs {
		if plan.pruned[pf.ImportPath] {
			outs[idx].pruned = true
		}
	}
	cgCtx := &moduleCodegenCtx{
		req:            req,
		cache:          cache,
		tmpDir:         tmpDir,
		profDetail:     profDetail,
		plan:           plan,
		actionIDs:      actionIDs,
		pkgByPath:      pkgByPath,
		pkgIdxByPath:   pkgIdxByPath,
		hirReaders:     hirReaders,
		ensureHIR:      ensureHIR,
		cgoObjsByPath:  cgoObjsByPath,
		cgoFlagsByPath: cgoFlagsByPath,
		asmState:       asmState,
		llvmSem:        llvmSem,
		mirSem:         mirSem,
	}
	cgErr := builddag.Run(context.Background(), plan.codegenNodes, cgWorkers, func(ctx context.Context, impPath string) error {
		out, err := cgCtx.compilePackage(impPath)
		if err != nil {
			return err
		}
		outs[pkgIdxByPath[impPath]] = out
		return nil
	})
	if cgErr != nil {
		return stats, cgErr
	}
	tCodegen := time.Now()

	// Release heavy Phase 1-3 IR/HIR/analysis tables before ThinLTO and linking.
	facts.ReleaseAnalysisState()
	asmState = nil
	hirReaders = nil
	hirOnceByPath = nil
	cgCtx = nil

	stats.TotalPackages = 0
	var objFiles, initSyms, extraLinkFlags []string
	var mainSym string
	var mainIsCoro, hasEmbeddedEntry, needStdHooks bool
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
		if pf.ImportPath == "internal/cpu" || pf.ImportPath == "internal/bytealg" {
			needStdHooks = true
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

	if mainSym == "" && !facts.IsLibraryBuild {
		return stats, fmt.Errorf("driver: entry package is not package main")
	}

	// Only emit a separate entry.o if main.o did not already embed C main(argc, argv).
	if !hasEmbeddedEntry && (mainSym != "" || facts.IsLibraryBuild) {
		if facts.IsLibraryBuild {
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
			RuntimeInitFlags: facts.RuntimeInitFlags,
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

	if needStdHooks {
		hooksKey := "stdhooks_v3_" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte(targetFP)); return s[:8] }()) + facts.BackendKeySuffix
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

	// Phase 4: ThinLTO, Native/Wasm/Firmware Linking & Packaging.
	linkOut := req.OutputPath
	fwFmt := resolveFirmwareFormat(req.Target, req.OutputPath)
	if fwFmt != "" {
		linkOut = filepath.Join(tmpDir, "firmware.elf")
	}
	if useLTO {
		var bcFiles, nativeObjs []string
		for _, p := range objFiles {
			if (!useKBCThinLTO && isBitcodeFile(p)) || (useKBCThinLTO && isKBCFile(p)) {
				bcFiles = append(bcFiles, p)
			} else {
				nativeObjs = append(nativeObjs, p)
			}
		}
		if len(rt.bcPaths) > 0 {
			bcFiles = append(bcFiles, rt.bcPaths...)
		}
		if len(bcFiles) > 0 {
			ltoOutDir := filepath.Join(tmpDir, "lto_objs")
			ltoCacheDir := ""
			if req.CacheDir != "" {
				if useKBCThinLTO {
					ltoCacheDir = filepath.Join(req.CacheDir, "thinlto_kova")
				} else {
					ltoCacheDir = filepath.Join(req.CacheDir, "thinlto")
				}
			}
			ltoObjs, lerr := ltoLinker.LinkThinLTO(bcFiles, ltoOutDir, ltoCacheDir, req.Opts.OptLevel, facts.WPDTargets)
			if lerr != nil {
				apiWg.Wait()
				return stats, fmt.Errorf("driver: ThinLTO failed: %w", lerr)
			}
			ltoObjs = attachNativePCLN(ltoObjs, req.Target, facts.EmbedNativePCLN, false, tmpDir)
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
		linkErr = linkCArchive(objFiles, rt.obj, linkOut, facts.CArchiveExports)
	case "c-shared":
		linkErr = linkCShared(req.Target, req.CacheDir, objFiles, rt.obj, allLibs, linkOut, facts.HasCCallback)
	default:
		linkErr = linkObjectsForTarget(req.Target, req.CacheDir, objFiles, rt.obj, allLibs, linkOut, facts.HasCCallback)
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

func resolveModuleForBuild(req BuildModuleRequest) (*ModuleInfo, string, error) {
	entryPkg := req.EntryPkg
	mod, err := ParseGoModWithOptions(req.ModuleDir, req.ModFile, req.ModMode)
	if err == nil {
		return mod, entryPkg, nil
	}
	if !os.IsNotExist(err) {
		return nil, "", err
	}
	absDir, aerr := filepath.Abs(req.ModuleDir)
	if aerr != nil {
		absDir = req.ModuleDir
	}
	if modDir, ok := findEnclosingGoMod(absDir, true); ok {
		if m, perr := ParseGoModWithOptions(modDir, req.ModFile, req.ModMode); perr == nil {
			if len(req.EntryFiles) == 0 && (entryPkg == "" || entryPkg == ".") {
				if rel, rerr := filepath.Rel(modDir, absDir); rerr == nil && rel != "" && rel != "." {
					entryPkg = "./" + filepath.ToSlash(rel)
				}
			}
			return m, entryPkg, nil
		}
	}
	goVer := "go1.26"
	if m := detectGOROOTMinor(req.GOROOT); m >= 20 {
		goVer = fmt.Sprintf("go1.%d", m)
	}
	modPath := "command-line-arguments"
	if detectAdHocPackageName(absDir, req.EntryFiles) == "main" {
		modPath = "main"
	}
	return &ModuleInfo{
		RootDir:   absDir,
		Module:    modPath,
		GoVersion: goVer,
		ModMode:   req.ModMode,
		Replaces:  make(map[string]string),
	}, entryPkg, nil
}

func resolveWorkerBudget(sess *BuildSession, maxCap int) int {
	w := runtime.GOMAXPROCS(0)
	if v := strings.TrimSpace(os.Getenv("LLGO2_JOBS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < w {
			w = n
		}
	}
	if maxCap > 0 && w > maxCap {
		w = maxCap
	}
	if sess != nil && sess.Workers > 0 && sess.Workers < w {
		w = sess.Workers
	}
	if w < 1 {
		w = 1
	}
	return w
}

func collectReferencedPkgPaths(directImports []string, hirCP *frontend.CheckedPackage, astSnap map[string]*frontend.CheckedPackage) map[string]bool {
	needDeps := make(map[string]bool, len(directImports)+8)
	for _, d := range directImports {
		needDeps[d] = true
	}
	addInfo := func(cp *frontend.CheckedPackage) {
		if cp == nil || cp.Info == nil {
			return
		}
		for _, obj := range cp.Info.Uses {
			if obj != nil && obj.Pkg() != nil && obj.Pkg().Path() != "" {
				needDeps[obj.Pkg().Path()] = true
			}
		}
		for _, sel := range cp.Info.Selections {
			if sel != nil && sel.Obj() != nil && sel.Obj().Pkg() != nil && sel.Obj().Pkg().Path() != "" {
				needDeps[sel.Obj().Pkg().Path()] = true
			}
		}
	}
	addInfo(hirCP)
	for p, acp := range astSnap {
		needDeps[p] = true
		addInfo(acp)
	}
	return needDeps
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
