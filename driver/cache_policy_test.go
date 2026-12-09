package driver

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

func TestCompilerBinarySaltAndActionID(t *testing.T) {
	s1 := compilerBinarySalt()
	s2 := compilerBinarySalt()
	if s1 == "" {
		t.Fatal("compilerBinarySalt returned empty string")
	}
	if s1 != s2 {
		t.Fatalf("compilerBinarySalt not deterministic: %q != %q", s1, s2)
	}

	pf := &PackageFiles{
		ImportPath: "example.com/a",
		Sources:    []frontend.SourceFile{{Name: "a.go", Src: "package a\nfunc F() int { return 1 }\n"}},
	}
	id1 := ComputeActionID(pf, "darwin/arm64", backend.OptO2, nil, nil)
	id2 := ComputeActionID(pf, "darwin/arm64", backend.OptO2, nil, nil)
	if id1 != id2 {
		t.Fatalf("ComputeActionID not deterministic: %s != %s", id1, id2)
	}
	pf2 := &PackageFiles{
		ImportPath: "example.com/a",
		Sources:    []frontend.SourceFile{{Name: "a.go", Src: "package a\nfunc F() int { return 2 }\n"}},
	}
	id3 := ComputeActionID(pf2, "darwin/arm64", backend.OptO2, nil, nil)
	if id1 == id3 {
		t.Fatalf("ComputeActionID did not change on source edit: %s", id1)
	}
}

func TestRuntimePackagePolicies(t *testing.T) {
	if !hir.SuppressLoopPreempt("internal/runtime/maps") || hir.SuppressLoopPreempt("encoding/json") {
		t.Fatal("unexpected SuppressLoopPreempt policy")
	}
	if !hir.SkipCrossPkgInline("runtime") || hir.SkipCrossPkgInline("encoding/json") {
		t.Fatal("unexpected SkipCrossPkgInline policy")
	}
	if !hir.SeedAllFuncsInReach("runtime") || hir.SeedAllFuncsInReach("encoding/json") {
		t.Fatal("unexpected SeedAllFuncsInReach policy")
	}
}

func TestEnsureGenericASTsTransitiveBinaryExport(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("resolve target: %v", err)
	}
	pkgC := &PackageFiles{
		ImportPath: "example.com/c",
		Sources: []frontend.SourceFile{{
			Name: "c.go",
			Src:  "package c\nfunc Leaf[T any](v T) T { return v }\n",
		}},
	}
	pkgB := &PackageFiles{
		ImportPath: "example.com/b",
		Imports:    []string{"example.com/c"},
		Sources: []frontend.SourceFile{{
			Name: "b.go",
			Src:  "package b\nimport \"example.com/c\"\ntype Box[T any] struct { V T }\nfunc (b Box[T]) Get() T { return c.Leaf(b.V) }\n",
		}},
	}
	pkgA := &PackageFiles{
		ImportPath: "example.com/a",
		Imports:    []string{"example.com/b"},
		Sources: []frontend.SourceFile{{
			Name: "a.go",
			Src:  "package a\nimport \"example.com/b\"\nfunc Use() int { x := b.Box[int]{V: 42}; return x.Get() }\n",
		}},
	}
	pkgs := []*PackageFiles{pkgC, pkgB, pkgA}
	exp := exportcache.New(t.TempDir())
	targetFP := spec.Triple
	typeKeys := computeTypeKeys(pkgs, targetFP)

	// Cold pass: populate binary export cache for c and b.
	coldImp := newMapImporter(exp, targetFP)
	for _, pf := range pkgs {
		coldImp.registerLazy(pf, spec, computeAPIKey(pf, targetFP), typeKeys[pf.ImportPath])
	}
	if _, err := coldImp.Import("example.com/b"); err != nil {
		t.Fatalf("cold import b: %v", err)
	}

	// Warm pass: import b from binary export (zero ASTs loaded initially).
	warmImp := newMapImporter(exp, targetFP)
	for _, pf := range pkgs {
		warmImp.registerLazy(pf, spec, computeAPIKey(pf, targetFP), typeKeys[pf.ImportPath])
	}
	cpA, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:  pkgA.ImportPath,
		Target:   spec,
		Importer: warmImp,
	}, pkgA.Sources)
	if err != nil {
		t.Fatalf("warm check a: %v", err)
	}
	if warmImp.hasAST("example.com/b") || warmImp.hasAST("example.com/c") {
		t.Fatal("expected warm pass to load b/c from binary export without ASTs initially")
	}

	// ensureGenericASTs must recover BOTH b and transitive generic dep c!
	_, asts := ensureGenericASTs(pkgA, cpA, pkgs, typeKeys, targetFP, spec, exp, warmImp)
	if asts["example.com/b"] == nil {
		t.Fatal("ensureGenericASTs missed direct generic dep example.com/b")
	}
	if asts["example.com/c"] == nil {
		t.Fatal("ensureGenericASTs missed transitive generic dep example.com/c")
	}
}

func TestAsmSrcHasDirectives(t *testing.T) {
	dummy := "//go:build amd64 || arm64\n\n// Empty file to allow bodyless functions.\n"
	if asmSrcHasDirectives(dummy) {
		t.Fatal("expected comment-only dummy.s to have no assembly directives")
	}
	realAsm := "#include \"textflag.h\"\nTEXT ·foo(SB),NOSPLIT,$0\n\tRET\n"
	if !asmSrcHasDirectives(realAsm) {
		t.Fatal("expected real Plan 9 assembly with TEXT directive to return true")
	}
}

func TestMatchFilenameOSArchWindowsUnix(t *testing.T) {
	spec, err := target.Resolve("windows", "arm64", "")
	if err != nil {
		t.Fatalf("resolve target: %v", err)
	}
	l := &Loader{Target: spec, Tags: map[string]bool{"windows": true, "arm64": true}}
	// Go's go/build/syslist.go does NOT treat "unix" as a GOOS filename suffix:
	// files like net/dnsclient_unix.go rely on //go:build tags, not filename filtering.
	if !l.matchFilenameOSArch("dnsclient_unix.go") {
		t.Fatal("expected dnsclient_unix.go to pass filename OS/arch filtering on windows/arm64")
	}
	if l.matchFilenameOSArch("fd_linux.go") {
		t.Fatal("expected fd_linux.go to be excluded on windows/arm64")
	}
	if !l.matchFilenameOSArch("fd_windows.go") {
		t.Fatal("expected fd_windows.go to match windows/arm64")
	}
}
