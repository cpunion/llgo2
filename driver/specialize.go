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
func specializeEntryGraph(loader *Loader, pkgs []*PackageFiles, spec *target.Spec, targetFP string, imp *mapImporter) ([]*PackageFiles, *frontend.CheckedPackage) {
	if len(pkgs) == 0 {
		return pkgs, nil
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
		return pkgs, nil
	}

	if err := entry.EnsureSources(); err != nil {
		return pkgs, nil
	}
	// Lightweight types2-only check of entry package (zero HIR/MIR/LLVM work,
	// using binary export data or body-stripped API stubs from exportcache).
	typeKeys := computeTypeKeys(pkgs, targetFP)
	for _, pf := range pkgs[:len(pkgs)-1] {
		imp.registerLazy(pf, spec, computeAPIKey(pf, targetFP), typeKeys[pf.ImportPath])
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
		return pkgs, nil
	}

	out := specrun.Specialize(entryCP, entry.Sources)
	if !out.Changed {
		return pkgs, entryCP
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
	if out.NeedsSpecRT {
		byPath[specrun.SpecRTImportPath] = &PackageFiles{
			ImportPath: specrun.SpecRTImportPath,
			GoVersion:  "go1.20",
			Imports:    []string{"unsafe"},
			Sources: []frontend.SourceFile{{
				Name: "<llgo2/spec>/specrt.go",
				Src:  specrun.SpecRTSource,
			}},
		}
	}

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
		return pkgs, nil
	}
	if loader != nil && loader.ForceRuntime && !visited["runtime"] && len(pruned) > 0 {
		entry := pruned[len(pruned)-1]
		pruned = pruned[:len(pruned)-1]
		if !visit("runtime") {
			return pkgs, nil
		}
		pruned = append(pruned, entry)
	}
	return pruned, nil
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

// extractImportsFast extracts import paths from Go source headers without full
// AST parsing (stops immediately at the first non-import top-level declaration).
func extractImportsFast(sources []frontend.SourceFile) []string {
	impSet := make(map[string]bool)
	var imports []string
	addPath := func(s string) {
		q1 := strings.IndexByte(s, '"')
		if q1 < 0 {
			q1 = strings.IndexByte(s, '`')
			if q1 < 0 {
				return
			}
			q2 := strings.IndexByte(s[q1+1:], '`')
			if q2 <= 0 {
				return
			}
			p := s[q1+1 : q1+1+q2]
			if p != "" && p != "C" && !impSet[p] {
				impSet[p] = true
				imports = append(imports, p)
			}
			return
		}
		q2 := strings.IndexByte(s[q1+1:], '"')
		if q2 <= 0 {
			return
		}
		p := s[q1+1 : q1+1+q2]
		if p != "" && p != "C" && !impSet[p] {
			impSet[p] = true
			imports = append(imports, p)
		}
	}
	for _, sf := range sources {
		src := sf.Src
		inBlock := false
		inComment := false
		for len(src) > 0 {
			var line string
			if nl := strings.IndexByte(src, '\n'); nl >= 0 {
				line = src[:nl]
				src = src[nl+1:]
			} else {
				line = src
				src = ""
			}
			s := strings.TrimSpace(line)
			if inComment {
				if end := strings.Index(s, "*/"); end >= 0 {
					inComment = false
					s = strings.TrimSpace(s[end+2:])
				} else {
					continue
				}
			}
			if s == "" || strings.HasPrefix(s, "//") {
				continue
			}
			if strings.HasPrefix(s, "/*") {
				if end := strings.Index(s[2:], "*/"); end >= 0 {
					s = strings.TrimSpace(s[end+4:])
					if s == "" {
						continue
					}
				} else {
					inComment = true
					continue
				}
			}
			if inBlock {
				if strings.HasPrefix(s, ")") {
					inBlock = false
					continue
				}
				if idx := strings.Index(s, "//"); idx >= 0 {
					s = s[:idx]
				}
				addPath(s)
				continue
			}
			if strings.HasPrefix(s, "package ") || strings.HasPrefix(s, "package\t") {
				continue
			}
			if strings.HasPrefix(s, "import") && (len(s) == 6 || s[6] == ' ' || s[6] == '\t' || s[6] == '(' || s[6] == '"') {
				rest := strings.TrimSpace(s[6:])
				if strings.HasPrefix(rest, "(") {
					inBlock = true
					if closeIdx := strings.IndexByte(rest, ')'); closeIdx > 0 {
						addPath(rest[1:closeIdx])
						inBlock = false
					} else {
						addPath(rest[1:])
					}
				} else {
					addPath(rest)
				}
				continue
			}
			// Reached first non-import top-level declaration (func/type/var/const).
			break
		}
	}
	sort.Strings(imports)
	return imports
}
