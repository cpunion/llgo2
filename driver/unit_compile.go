package driver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/obj"
	"github.com/xgo-dev/llgo2/backend/plan9asm"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/internal/fsutil"
	"github.com/xgo-dev/llgo2/target"
)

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

type asmCompileState struct {
	mu        sync.Mutex
	checked   map[string]*frontend.CheckedPackage
	imp       *mapImporter
	remaining int
}

// attachNativePCLN ensures compact per-object LPCLN1 sidecars/sections are
// attached for native darwin/linux/windows objects when embedNativePCLN is on.
func attachNativePCLN(objs []string, spec *target.Spec, embedNativePCLN, useLTO bool, tmpDir string) []string {
	if !embedNativePCLN || useLTO || spec == nil || spec.Embedded ||
		(spec.GOOS != "darwin" && spec.GOOS != "linux" && spec.GOOS != "windows") {
		return objs
	}
	out := make([]string, 0, len(objs)*2)
	for _, op := range objs {
		if pclnObj, replaces, perr := obj.EnsurePCLNObj(op, spec.GOOS, spec.GOARCH, spec.Triple, tmpDir); perr == nil && pclnObj != "" {
			if replaces {
				out = append(out, pclnObj)
			} else {
				out = append(out, op, pclnObj)
			}
		} else {
			out = append(out, op)
		}
	}
	return out
}

func cachePkgDarwinFrameworks(pf *PackageFiles, spec *target.Spec) {
	if pf != nil && spec != nil && spec.GOOS == "darwin" && len(pf.DarwinFrameworks) == 0 && len(pf.Sources) > 0 {
		pf.DarwinFrameworks = extractDarwinFrameworks(pf.Sources)
	}
}

func pkgDarwinFrameworks(pf *PackageFiles, spec *target.Spec) []string {
	if pf == nil || spec == nil || spec.GOOS != "darwin" {
		return nil
	}
	if len(pf.DarwinFrameworks) > 0 {
		return pf.DarwinFrameworks
	}
	if len(pf.Sources) > 0 {
		return extractDarwinFrameworks(pf.Sources)
	}
	return nil
}

type moduleCodegenCtx struct {
	req            BuildModuleRequest
	cache          *Cache
	tmpDir         string
	profDetail     bool
	plan           *phase2Plan
	actionIDs      map[string]string
	pkgByPath      map[string]*PackageFiles
	pkgIdxByPath   map[string]int
	hirReaders     map[string]*hir.Reader
	ensureHIR      func(string) (*hir.Reader, bool)
	cgoObjsByPath  map[string][]string
	cgoFlagsByPath map[string][]string
	asmState       *asmCompileState
	llvmSem        chan struct{}
	mirSem         chan struct{}
}

func (c *moduleCodegenCtx) compilePkgAsm(impPath, pkgPath, aid string, idx int, pf *PackageFiles) ([]string, error) {
	if !pf.HasAsmFiles() {
		return nil, nil
	}
	asmKey := aid + c.plan.facts.ModeKeySuffix
	if cachedAsm := c.cache.LookupAsm(asmKey); len(cachedAsm) > 0 {
		return cachedAsm, nil
	}
	if err := pf.EnsureSources(); err != nil {
		return nil, fmt.Errorf("package %s: %w", pf.ImportPath, err)
	}
	llComp, ok := c.req.Backend.(backend.LLCompiler)
	if !ok {
		return nil, fmt.Errorf("package %s: backend does not support compiling Plan 9 assembly (.ll)", pf.ImportPath)
	}
	c.asmState.mu.Lock()
	cp := c.asmState.checked[impPath]
	curImp := c.asmState.imp
	c.asmState.mu.Unlock()
	if cp == nil {
		var perr error
		cp, perr = frontend.ParseAndCheck(frontend.Config{
			PkgPath:   pf.ImportPath,
			PkgDir:    pf.Dir,
			GoVersion: pf.GoVersion,
			Target:    c.req.Target,
			Importer:  curImp,
		}, pf.Sources)
		if perr != nil {
			return nil, fmt.Errorf("package %s: %w", pf.ImportPath, perr)
		}
	}
	pkgSnap := curImp.snapshotPkgs()
	var asmObjBytes [][]byte
	var uncachedPaths []string
	opts := c.req.Opts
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
		if c.cache != nil {
			asmObjBytes = append(asmObjBytes, asmRes.Object)
		} else {
			ap := filepath.Join(c.tmpDir, fmt.Sprintf("pkg_%d_asm_%d.o", idx, aIdx))
			if err := os.WriteFile(ap, asmRes.Object, 0o644); err != nil {
				return nil, err
			}
			uncachedPaths = append(uncachedPaths, ap)
		}
	}
	c.asmState.mu.Lock()
	delete(c.asmState.checked, impPath)
	c.asmState.remaining--
	if c.asmState.remaining <= 0 {
		c.asmState.checked = nil
		c.asmState.imp = nil
	}
	c.asmState.mu.Unlock()
	cachePkgDarwinFrameworks(pf, c.req.Target)
	pf.Sources = nil
	if c.cache != nil && len(asmObjBytes) > 0 {
		return c.cache.StoreAsm(asmKey, asmObjBytes)
	}
	return uncachedPaths, nil
}

func (c *moduleCodegenCtx) compilePackage(impPath string) (pkgBuildOut, error) {
	facts := c.plan.facts
	idx := c.pkgIdxByPath[impPath]
	pf := c.pkgByPath[impPath]
	aid := c.actionIDs[impPath]

	var keepFuncs map[hir.FuncID]bool
	var keepVTs map[int]bool
	var prunedInitStmts map[int]bool
	var isMainPkg bool
	var pkgPath string
	var wantInit bool
	var reader *hir.Reader

	if facts.CachedPlan != nil {
		m := facts.CachedPlan.pkgs[impPath]
		isMainPkg = m.pkgName == "main"
		pkgPath = m.pkgPath
		wantInit = (m.hasInit && m.reachableInit) || len(facts.PkgStrOverrides[impPath]) > 0
		if impPath == facts.EntryPath {
			reader, _ = c.ensureHIR(impPath)
			keepFuncs = facts.CachedPlan.entryKeepFuncs
			if keepFuncs == nil {
				keepFuncs = map[hir.FuncID]bool{}
			}
			keepVTs = facts.CachedPlan.entryKeepVTs
			if keepVTs == nil {
				keepVTs = map[int]bool{}
			}
			prunedInitStmts = facts.CachedPlan.entryPrunedInit
		}
	} else {
		if facts.Reach != nil {
			keepFuncs = facts.Reach.ReachableFuncs[impPath]
			if keepFuncs == nil {
				keepFuncs = map[hir.FuncID]bool{}
			}
			keepVTs = facts.Reach.ReachableVTables[impPath]
			if keepVTs == nil {
				keepVTs = map[int]bool{}
			}
			prunedInitStmts = facts.Reach.PrunedInitStmts[impPath]
		}
		reader = c.hirReaders[impPath]
		isMainPkg = reader.Pkg.Name == "main"
		pkgPath = reader.Pkg.Path
		wantInit = (reader.Pkg.HasInit && (facts.Reach == nil || facts.Reach.ReachableInits[impPath])) || len(facts.PkgStrOverrides[impPath]) > 0
	}

	objKey := c.plan.objKeys[impPath]
	var out pkgBuildOut
	if wantInit {
		out.initSym = pkgPath + ".init"
	}

	// Fast path: cached .o hit!
	if cachedObjs, hit := c.plan.cachedObjs[impPath]; hit {
		asmObjs, err := c.compilePkgAsm(impPath, pkgPath, aid, idx, pf)
		if err != nil {
			return out, err
		}
		out.cacheHit = true
		out.objs = append(out.objs, attachNativePCLN(cachedObjs, c.req.Target, facts.EmbedNativePCLN, facts.UseLTO, c.tmpDir)...)
		out.objs = append(out.objs, asmObjs...)
		if isMainPkg {
			out.mainSym = pkgPath + ".main"
			out.hasEmbeddedEntry = true
		}
		out.objs = append(out.objs, c.cgoObjsByPath[pf.ImportPath]...)
		out.extraLinkFlags = append(out.extraLinkFlags, c.cgoFlagsByPath[pf.ImportPath]...)
		out.extraLinkFlags = append(out.extraLinkFlags, pkgDarwinFrameworks(pf, c.req.Target)...)
		return out, nil
	}

	var mainEntrySym string
	var mainEntryIsCoro bool
	compileAndStoreGoObj := func() ([]string, error) {
		if c.cache != nil && !(c.req.Opts.EmitIR && !pf.IsStd) {
			if cached, hit := c.cache.LookupObjs(objKey); hit {
				return cached, nil
			}
		}
		tPkgStart := time.Now()
		c.mirSem <- struct{}{}
		unit, uerr := buildBackendUnit(reader, c.req.Target, unitBuildConfig{
			optLevel:                   int(c.req.Opts.OptLevel),
			debugInfo:                  c.req.Opts.DebugInfo,
			pruneReflect:               facts.PruneReflect,
			keepFuncs:                  keepFuncs,
			keepVTs:                    keepVTs,
			prunedInitStmts:            prunedInitStmts,
			stringOverrides:            facts.PkgStrOverrides[impPath],
			disableExportedIfaceEscape: facts.IsSharedStdPkg(pf),
			facts:                      facts,
		})
		if uerr != nil {
			<-c.mirSem
			return nil, uerr
		}
		tPkgMIR := time.Now()
		if isMainPkg {
			unit.InitSyms = facts.AllInitSyms
			unit.RuntimeInitFlags = facts.RuntimeInitFlags
			if facts.IsLibraryBuild {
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
		opts := c.req.Opts
		if facts.UseLTO {
			opts.EmitObject = false
			opts.EmitBitcode = true
		} else {
			opts.EmitObject = true
			if len(facts.WPDTargets) > 0 && !facts.IsSharedStdPkg(pf) {
				opts.WPDTargets = facts.WPDTargets
			}
		}
		if facts.IsFreestanding {
			opts.FunctionSections = true
		}
		var shards []*backend.Unit
		if !facts.UseLTO && !isMainPkg && !facts.IsFreestanding && c.req.Opts.OptLevel >= backend.OptO1 && c.req.Opts.OptLevel <= backend.OptO3 {
			shards = backend.ShardUnit(unit)
		} else {
			shards = []*backend.Unit{unit}
		}
		numFuncs := len(unit.Funcs)
		unit = nil
		<-c.mirSem

		objBlobs := make([][]byte, len(shards))
		pclnBlobs := make([][]byte, len(shards))
		if len(shards) == 1 {
			c.llvmSem <- struct{}{}
			res, cerr := c.req.Backend.CompileUnit(shards[0], opts)
			<-c.llvmSem
			if cerr != nil {
				return nil, fmt.Errorf("codegen %s: %w", pf.ImportPath, cerr)
			}
			if facts.UseLTO {
				objBlobs[0] = res.Bitcode
				pclnBlobs[0] = res.PCLN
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
					c.llvmSem <- struct{}{}
					sres, serr := c.req.Backend.CompileUnit(shards[sIdx], opts)
					<-c.llvmSem
					if serr != nil {
						shardErrs[sIdx] = serr
						return
					}
					objBlobs[sIdx] = sres.Object
					pclnBlobs[sIdx] = sres.PCLN
				}(si)
			}
			c.llvmSem <- struct{}{}
			s0res, s0err := c.req.Backend.CompileUnit(shards[0], opts)
			<-c.llvmSem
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
		if c.profDetail && time.Since(tPkgStart) >= 30*time.Millisecond {
			fmt.Fprintf(os.Stderr, "  [cg] %-32s total=%4dms mir=%3dms llvm=%4dms funcs=%d shards=%d\n",
				pf.ImportPath, time.Since(tPkgStart).Milliseconds(), tPkgMIR.Sub(tPkgStart).Milliseconds(),
				time.Since(tPkgMIR).Milliseconds(), numFuncs, len(shards))
		}

		var paths []string
		if c.cache != nil {
			var serr error
			paths, serr = c.cache.StoreObjs(objKey, objBlobs)
			if serr != nil {
				return nil, serr
			}
		} else {
			ext := ".o"
			if facts.UseLTO {
				ext = ".bc"
			}
			paths = make([]string, len(objBlobs))
			for si, blob := range objBlobs {
				var op string
				if len(objBlobs) == 1 {
					op = filepath.Join(c.tmpDir, fmt.Sprintf("pkg_%d%s", idx, ext))
				} else {
					op = filepath.Join(c.tmpDir, fmt.Sprintf("pkg_%d_s%d%s", idx, si, ext))
				}
				if werr := os.WriteFile(op, blob, 0o644); werr != nil {
					return nil, werr
				}
				paths[si] = op
			}
		}
		pclnExt := ".pcln"
		if facts.UseLTO {
			pclnExt = ".kpcln"
		}
		for si, pb := range pclnBlobs {
			if len(pb) > 0 && si < len(paths) && paths[si] != "" {
				_ = fsutil.WriteAtomic(paths[si]+pclnExt, pb)
			}
		}
		return paths, nil
	}

	if isMainPkg {
		out.hasEmbeddedEntry = true
	}
	var objPaths []string
	var objErr error
	if c.req.Session != nil && c.cache != nil && !isMainPkg && !(c.req.Opts.EmitIR && !pf.IsStd) {
		objPaths, objErr = c.req.Session.DoObj(objKey, compileAndStoreGoObj)
	} else {
		objPaths, objErr = compileAndStoreGoObj()
	}
	if objErr != nil {
		return out, objErr
	}

	asmObjs, err := c.compilePkgAsm(impPath, pkgPath, aid, idx, pf)
	if err != nil {
		return out, err
	}
	out.objs = append(out.objs, attachNativePCLN(objPaths, c.req.Target, facts.EmbedNativePCLN, facts.UseLTO, c.tmpDir)...)
	out.objs = append(out.objs, asmObjs...)

	if reader.Pkg.Name == "main" {
		out.mainSym = mainEntrySym
		if out.mainSym == "" {
			out.mainSym = reader.Pkg.Path + ".main"
		}
		out.mainIsCoro = mainEntryIsCoro
	}
	out.objs = append(out.objs, c.cgoObjsByPath[pf.ImportPath]...)
	out.extraLinkFlags = append(out.extraLinkFlags, c.cgoFlagsByPath[pf.ImportPath]...)
	out.extraLinkFlags = append(out.extraLinkFlags, pkgDarwinFrameworks(pf, c.req.Target)...)
	return out, nil
}
