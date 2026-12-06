package driver

import (
	"fmt"
	"os"

	"github.com/xgo-dev/llgo2/driver/cgo"
)

// preprocessCgoGraph runs driver/cgo on any package importing "C" and loads any
// newly introduced stdlib dependencies (such as "runtime/cgo" and "syscall")
// into topological order.
func preprocessCgoGraph(
	loader *Loader,
	pkgs []*PackageFiles,
	req BuildModuleRequest,
	tmpDir string,
	cgoObjsByPath map[string][]string,
	cgoFlagsByPath map[string][]string,
) ([]*PackageFiles, error) {
	cgoMode := cgo.ModeClassic
	if os.Getenv("CGO_ENABLED") == "bindings" {
		cgoMode = cgo.ModeBindings
	}

	changed := false
	for _, pf := range pkgs {
		if pf.lazySources && !pf.HasImportC {
			continue
		}
		if err := pf.EnsureSources(); err != nil {
			return nil, fmt.Errorf("package %s: %w", pf.ImportPath, err)
		}
		if !cgo.HasImportC(pf.Sources) {
			continue
		}
		if os.Getenv("LLGO2_PROFILE") != "" {
			fmt.Fprintf(os.Stderr, "[llgo2-profile] cgo.Process %s (lazy=%v hasC=%v)\n", pf.ImportPath, pf.lazySources, pf.HasImportC)
		}
		cres, err := cgo.Process(cgo.Request{
			PkgPath:   pf.ImportPath,
			PkgDir:    pf.Dir,
			GOROOT:    req.GOROOT,
			Target:    req.Target,
			Sources:   pf.Sources,
			CacheDir:  req.CacheDir,
			TempDir:   tmpDir,
			Mode:      cgoMode,
			EnableLTO: req.Opts.EnableLTO,
		})
		if err != nil {
			return nil, fmt.Errorf("package %s: %w", pf.ImportPath, err)
		}
		pf.Sources = cres.GoSources
		pf.AsmFiles = append(pf.AsmFiles, cres.AsmFiles...)
		pf.Imports = extractImportsFromSources(pf.Sources)
		cgoObjsByPath[pf.ImportPath] = cres.ObjFiles
		cgoFlagsByPath[pf.ImportPath] = cres.ExtraFlags
		changed = true
	}
	if !changed || len(pkgs) == 0 {
		return pkgs, nil
	}

	// Rebuild topological order including newly added imports (e.g. runtime/cgo, syscall).
	byPath := make(map[string]*PackageFiles, len(pkgs))
	for _, pf := range pkgs {
		byPath[pf.ImportPath] = pf
	}
	visited := make(map[string]bool)
	var ordered []*PackageFiles
	var visit func(impPath string) error
	visit = func(impPath string) error {
		if impPath == "unsafe" || visited[impPath] {
			return nil
		}
		pf, ok := byPath[impPath]
		if !ok {
			loaded, err := loader.loadSinglePackage(impPath)
			if err != nil {
				return err
			}
			pf = loaded
			byPath[impPath] = pf
		}
		visited[impPath] = true
		for _, dep := range pf.Imports {
			if err := visit(dep); err != nil {
				return err
			}
		}
		ordered = append(ordered, pf)
		return nil
	}
	entryPath := pkgs[len(pkgs)-1].ImportPath
	if err := visit(entryPath); err != nil {
		return nil, err
	}
	return ordered, nil
}
