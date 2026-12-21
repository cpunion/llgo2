package driver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xgo-dev/llgo2/driver/cgo"
	"github.com/xgo-dev/llgo2/driver/native"
)

// preprocessCgoGraph runs driver/cgo on any package importing "C" (loading newly
// introduced stdlib deps like "runtime/cgo" and "syscall" into topological order)
// and auto-compiles target-matching sibling native files (.c/.cc/.cpp/.cxx/.m/.mm/.S/.asm)
// for ALL packages (even those without `import "C"`).
func preprocessCgoGraph(
	loader *Loader,
	pkgs []*PackageFiles,
	req BuildModuleRequest,
	tmpDir string,
	enableClangLTO bool,
	cgoObjsByPath map[string][]string,
	cgoFlagsByPath map[string][]string,
	cgoReqsByPath map[string]cgo.Request,
) ([]*PackageFiles, bool, error) {
	cgoMode := cgo.ModeClassic
	if os.Getenv("CGO_ENABLED") == "bindings" {
		cgoMode = cgo.ModeBindings
	}

	// Check whether any package in the graph imports "C" before running the
	// pre-cgo C->Go callback scan, keeping pure-Go builds at 0 extra source I/O.
	anyImportC := false
	for _, pf := range pkgs {
		if pf.lazySources && !pf.HasImportC {
			continue
		}
		if err := pf.EnsureSources(); err != nil {
			return nil, false, fmt.Errorf("package %s: %w", pf.ImportPath, err)
		}
		if cgo.HasImportC(pf.Sources) {
			anyImportC = true
			break
		}
	}
	preCgoHasCCallback := false
	if anyImportC {
		preCgoHasCCallback = graphHasCCallbackPreCgo(pkgs, req.ExtraPkgs)
	}

	cgoHandled := make(map[string]bool)
	changed := false
	for _, pf := range pkgs {
		if pf.lazySources && !pf.HasImportC {
			continue
		}
		if err := pf.EnsureSources(); err != nil {
			return nil, false, fmt.Errorf("package %s: %w", pf.ImportPath, err)
		}
		if !cgo.HasImportC(pf.Sources) {
			continue
		}
		if os.Getenv("LLGO2_PROFILE") != "" {
			fmt.Fprintf(os.Stderr, "[llgo2-profile] cgo.Process %s (lazy=%v hasC=%v fence=%v)\n", pf.ImportPath, pf.lazySources, pf.HasImportC, preCgoHasCCallback)
		}
		creq := cgo.Request{
			PkgPath:     pf.ImportPath,
			PkgDir:      pf.Dir,
			GOROOT:      req.GOROOT,
			Target:      req.Target,
			Sources:     pf.Sources,
			CacheDir:    req.CacheDir,
			TempDir:     tmpDir,
			Mode:        cgoMode,
			EnableLTO:   enableClangLTO,
			EnableFence: preCgoHasCCallback,
		}
		cres, err := cgo.Process(creq)
		if err != nil {
			return nil, false, fmt.Errorf("package %s: %w", pf.ImportPath, err)
		}
		if !preCgoHasCCallback && cgoReqsByPath != nil {
			cgoReqsByPath[pf.ImportPath] = creq
		}
		pf.Sources = cres.GoSources
		pf.AsmFiles = append(pf.AsmFiles, cres.AsmFiles...)
		pf.Imports = extractImportsFromSources(pf.Sources)
		cgoObjsByPath[pf.ImportPath] = cres.ObjFiles
		cgoFlagsByPath[pf.ImportPath] = cres.ExtraFlags
		cgoHandled[pf.ImportPath] = true
		changed = true
	}

	resultPkgs := pkgs
	if changed && len(pkgs) > 0 {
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
			return nil, false, err
		}
		resultPkgs = ordered
	}

	// Auto-compile same-directory sibling native sources (.c/.cc/.cpp/.cxx/.m/.mm/.S/.asm)
	// for any package that did not go through cgo.Process, filtered by *_GOOS / *_GOARCH
	// filename suffixes and //go:build / // +build comments.
	targetOS := ""
	targetFP := "host"
	if req.Target != nil {
		targetOS = req.Target.GOOS
		targetFP = req.Target.Fingerprint()
	}
	var nativeCache string
	if req.CacheDir != "" {
		nativeCache = filepath.Join(req.CacheDir, "native")
	}
	for _, pf := range resultPkgs {
		if cgoHandled[pf.ImportPath] || pf.Dir == "" || strings.HasPrefix(pf.Dir, "<") {
			continue
		}
		if pf.lazySources && !pf.HasNativeFiles {
			continue
		}
		siblings := native.DiscoverSiblingFiles(pf.Dir, req.Target)
		if len(siblings) == 0 {
			continue
		}
		baseFlags := []string{"-O2", "-I" + pf.Dir}
		if req.Target != nil && req.Target.IsWasm() {
			baseFlags = append([]string{"--target=" + req.Target.Triple}, baseFlags...)
		} else if req.Target != nil && req.Target.Embedded {
			baseFlags = append([]string{"--target=" + req.Target.Triple, "-ffreestanding"}, baseFlags...)
			if req.Target.CPU != "" {
				baseFlags = append(baseFlags, "-mcpu="+req.Target.CPU)
			}
			if req.Target.TargetABI != "" {
				baseFlags = append(baseFlags, "-mabi="+req.Target.TargetABI)
			}
		} else {
			if req.Target != nil && req.Target.GOOS == "windows" {
				baseFlags = append(baseFlags, "-fno-omit-frame-pointer", "-mno-omit-leaf-frame-pointer")
			} else {
				baseFlags = append(baseFlags, "-funwind-tables", "-fexceptions", "-fno-omit-frame-pointer", "-mno-omit-leaf-frame-pointer")
			}
		}
		if enableClangLTO && (req.Target == nil || (!req.Target.IsWasm() && !req.Target.Embedded)) {
			baseFlags = append([]string{"-flto=thin"}, baseFlags...)
		}
		if req.Opts.DebugInfo {
			baseFlags = append(baseFlags, "-g")
		}
		hasCXX := false
		for _, srcPath := range siblings {
			if native.IsCXXSourcePath(srcPath) {
				hasCXX = true
			}
			obj, _, err := native.CompileUnit(native.CompileRequest{
				WorkDir:    pf.Dir,
				SourcePath: srcPath,
				Flags:      baseFlags,
				TargetOS:   targetOS,
				TargetFP:   targetFP,
				CacheDir:   nativeCache,
				TempDir:    tmpDir,
			})
			if err != nil {
				return nil, false, fmt.Errorf("package %s: %w", pf.ImportPath, err)
			}
			cgoObjsByPath[pf.ImportPath] = append(cgoObjsByPath[pf.ImportPath], obj)
		}
		if hasCXX && req.Target != nil && !req.Target.IsWasm() && !req.Target.Embedded {
			cgoFlagsByPath[pf.ImportPath] = append(cgoFlagsByPath[pf.ImportPath], "-lc++")
		}
	}

	return resultPkgs, preCgoHasCCallback, nil
}
