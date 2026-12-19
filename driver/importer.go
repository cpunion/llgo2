package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/target"
)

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
	// Only retain full AST + types2.Info for packages that declare generics
	// (needed for cross-package monomorphization). Non-generic packages only
	// need *types2.Package in m.pkgs, avoiding multi-GB AST retention in large
	// multi-hundred-package builds (e.g. k8s.io/client-go, iXGo).
	if pkgHasGenericDecls(cp) {
		m.asts[path] = cp
	}
}

// clearASTs releases all retained CheckedPackage ASTs / types2.Info maps once
// Phase 1 HIR construction finishes, keeping only lightweight *types2.Package
// entries in m.pkgs for any Phase 3 Plan 9 assembly checks.
func (m *mapImporter) clearASTs() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.asts = nil
	for _, lp := range m.lazyByPath {
		lp.cp = nil
	}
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
		if m.forceAST[path] || pkgHasGenericDecls(cp) {
			lp.cp = cp
		}
		if m.exp != nil && lp.typeKey != "" {
			m.exp.PutBinaryExport(lp.typeKey, cp.Pkg)
		}
		lp.pf.ReleaseSources()
	})
	if lp.err != nil {
		return nil, lp.err
	}
	m.mu.Lock()
	m.pkgs[path] = lp.pkg
	if lp.cp != nil && m.asts != nil {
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

