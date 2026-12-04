package driver

import (
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/specialize/specrun"
	"github.com/xgo-dev/llgo2/target"
)

var specializableImports = map[string]bool{
	"fmt":             true,
	"encoding/json":   true,
	"encoding/binary": true,
	"reflect":         true,
}

// specializeEntryGraph attempts entry-package specialization (fmt/json/binary/reflect)
// before HIR/MIR/LLVM codegen. When all uses of a stdlib package in the entry
// package are statically covered, that import is removed and unreachable stdlib
// packages are pruned from the compilation graph.
//
// Passing the caller's mapImporter allows BuildModule to reuse already-checked
// dependency *types2.Package objects (e.g. bytes, io, errors) instead of
// re-parsing and re-checking them in Phase 1.
func specializeEntryGraph(loader *Loader, pkgs []*PackageFiles, spec *target.Spec, imp *mapImporter) []*PackageFiles {
	if len(pkgs) == 0 {
		return pkgs
	}
	entry := pkgs[len(pkgs)-1]
	hasCandidate := false
	for _, impPath := range entry.Imports {
		if specializableImports[impPath] {
			hasCandidate = true
			break
		}
	}
	if !hasCandidate {
		return pkgs
	}

	if err := entry.EnsureSources(); err != nil {
		return pkgs
	}
	// Lightweight types2-only check of entry package (zero HIR/MIR/LLVM work,
	// using body-stripped API stubs from exportcache when available).
	for _, pf := range pkgs[:len(pkgs)-1] {
		imp.registerLazy(pf, spec, "")
	}
	imp.prefetchImports(entry.Imports)
	entryCP, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   entry.ImportPath,
		PkgDir:    entry.Dir,
		GoVersion: entry.GoVersion,
		Target:    spec,
		Importer:  imp,
	}, entry.Sources)
	if err != nil {
		// Leave untouched so normal compilation reports the exact user error.
		return pkgs
	}

	out := specrun.Specialize(entryCP, entry.Sources)
	if !out.Changed {
		return pkgs
	}

	// Update entry package sources & recompute its direct imports.
	newImports := extractImportsFromSources(out.Sources)
	newEntry := *entry
	newEntry.Sources = out.Sources
	newEntry.GoDigests = nil
	newEntry.lazySources = false
	newEntry.Imports = newImports

	// Index existing loaded packages and prune unreachable subgraphs via DFS.
	byPath := make(map[string]*PackageFiles, len(pkgs))
	for _, pf := range pkgs[:len(pkgs)-1] {
		byPath[pf.ImportPath] = pf
	}
	byPath[newEntry.ImportPath] = &newEntry

	visited := make(map[string]bool)
	var pruned []*PackageFiles
	var visit func(impPath string) bool
	visit = func(impPath string) bool {
		if impPath == "unsafe" {
			return true
		}
		if visited[impPath] {
			return true
		}
		pf, ok := byPath[impPath]
		if !ok {
			loaded, err := loader.loadSinglePackage(impPath)
			if err != nil {
				return false
			}
			pf = loaded
			byPath[impPath] = pf
		}
		visited[impPath] = true
		for _, dep := range pf.Imports {
			if !visit(dep) {
				return false
			}
		}
		pruned = append(pruned, pf)
		return true
	}

	if !visit(newEntry.ImportPath) {
		return pkgs
	}
	return pruned
}

func extractImportsFromSources(sources []frontend.SourceFile) []string {
	impSet := make(map[string]bool)
	var imports []string
	for _, sf := range sources {
		fileAST, _ := frontend.ParseOnlyReader(sf.Name, strings.NewReader(sf.Src))
		if fileAST == nil {
			continue
		}
		for _, d := range fileAST.DeclList {
			if id, ok := d.(*syntax.ImportDecl); ok && id.Path != nil {
				p := strings.Trim(id.Path.Value, `"`)
				if p != "" && p != "C" && !impSet[p] {
					impSet[p] = true
					imports = append(imports, p)
				}
			}
		}
	}
	sort.Strings(imports)
	return imports
}
