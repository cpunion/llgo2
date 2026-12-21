package driver

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestComputeActionIDDeterministicNativeBytes(t *testing.T) {
	pf := &PackageFiles{
		ImportPath: "example.com/nat",
		Sources:    []frontend.SourceFile{{Name: "nat.go", Src: "package nat\n"}},
	}
	nativeFiles := map[string][]byte{
		"a.c": []byte("int a(void){return 1;}"),
		"b.c": []byte("int b(void){return 2;}"),
		"c.h": []byte("#define X 3"),
		"d.c": []byte("int d(void){return 4;}"),
	}
	first := ComputeActionID(pf, "linux/amd64", backend.OptO2, nil, nativeFiles)
	for i := 0; i < 64; i++ {
		got := ComputeActionID(pf, "linux/amd64", backend.OptO2, nil, nativeFiles)
		if got != first {
			t.Fatalf("ComputeActionID non-deterministic with nativeBytes at iter %d: %s != %s", i, got, first)
		}
	}
}

func TestHashReachKeyIncludesVTablesAndPrunedInit(t *testing.T) {
	kf := map[hir.FuncID]bool{1: true, 2: true}
	k1 := hashReachKey(kf, map[int]bool{0: true}, nil, false)
	k2 := hashReachKey(kf, map[int]bool{0: true, 1: true}, nil, false)
	if k1 == k2 {
		t.Fatalf("hashReachKey must change when keepVTs changes: %s", k1)
	}
	k3 := hashReachKey(kf, map[int]bool{0: true}, map[int]bool{3: true}, false)
	if k1 == k3 {
		t.Fatalf("hashReachKey must change when prunedInitStmts changes: %s", k1)
	}
	k4 := hashReachKey(kf, map[int]bool{0: true}, nil, true)
	if k1 == k4 {
		t.Fatalf("hashReachKey must change when pruneReflect changes: %s", k1)
	}
}

func TestCacheLookupObjsMultiShard(t *testing.T) {
	c, err := NewCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	paths, err := c.StoreObjs("multi_shard_key", [][]byte{[]byte("obj0"), []byte("obj1")})
	if err != nil {
		t.Fatalf("StoreObjs: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("expected 2 stored shard paths, got %d", len(paths))
	}
	if _, singleHit := c.LookupObj("multi_shard_key"); singleHit {
		t.Fatal("expected single-file LookupObj to miss on multi-shard entry")
	}
	got, hit := c.LookupObjs("multi_shard_key")
	if !hit || len(got) != 2 {
		t.Fatalf("expected LookupObjs to hit 2 shards, got hit=%v len=%d", hit, len(got))
	}
}

func TestBuildSessionSingleflightAndHIRIsolation(t *testing.T) {
	sess := NewBuildSession(t.TempDir(), 4, true)
	var calls int32
	var wg sync.WaitGroup
	results := make([][]string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p, err := sess.DoObj("same_obj_key", func() ([]string, error) {
				atomic.AddInt32(&calls, 1)
				time.Sleep(15 * time.Millisecond)
				return []string{"/tmp/foo.o"}, nil
			})
			if err != nil {
				t.Errorf("DoObj error: %v", err)
				return
			}
			results[idx] = p
		}(i)
	}
	wg.Wait()
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("DoObj ran %d times concurrently, want 1", got)
	}
	for i, r := range results {
		if len(r) != 1 || r[0] != "/tmp/foo.o" {
			t.Fatalf("results[%d] = %v, want [/tmp/foo.o]", i, r)
		}
	}

	// Verify concurrent LookupHIR returns independent *hir.Reader instances
	// (no shared Pkg.Bodies map race under -race).
	pkg := hir.NewPackage("example.com/iso", "iso", "go1.26", "darwin/arm64")
	fid := hir.FuncID(0)
	pkg.Funcs = append(pkg.Funcs, hir.FuncSummary{
		ID:    fid,
		Name:  pkg.Intern("F"),
		Sym:   pkg.Intern("example.com/iso.F"),
		Flags: hir.FlagHasBody,
	})
	pkg.Bodies[fid] = &hir.FuncBody{}
	blob, err := hir.Encode(pkg)
	if err != nil {
		t.Fatalf("hir.Encode: %v", err)
	}
	sess.StoreHIR("aid_iso", blob)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, ok := sess.LookupHIR("aid_iso")
			if !ok || r == nil {
				t.Errorf("LookupHIR missed")
				return
			}
			if _, derr := r.DecodeBody(fid); derr != nil {
				t.Errorf("DecodeBody: %v", derr)
			}
		}()
	}
	wg.Wait()
}

func TestStoreLookupAsmAtomicManifest(t *testing.T) {
	dir := t.TempDir()
	c, err := NewCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate another process mid-write: asm0.o exists, but asm1.o and manifest do not.
	if err := os.WriteFile(filepath.Join(dir, "partial_aid.asm0.o"), []byte("obj0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := c.LookupAsm("partial_aid"); len(got) != 0 {
		t.Fatalf("LookupAsm returned partial object list without commit manifest: %v", got)
	}
	// Full StoreAsm commits all objects + manifest atomically.
	stored, err := c.StoreAsm("full_aid", [][]byte{[]byte("a0"), []byte("a1"), []byte("a2")})
	if err != nil || len(stored) != 3 {
		t.Fatalf("StoreAsm failed: len=%d err=%v", len(stored), err)
	}
	got := c.LookupAsm("full_aid")
	if len(got) != 3 {
		t.Fatalf("LookupAsm = %v, want 3 objects", got)
	}
	// Missing member invalidates cache hit cleanly.
	if err := os.Remove(stored[2]); err != nil {
		t.Fatal(err)
	}
	if got := c.LookupAsm("full_aid"); len(got) != 0 {
		t.Fatalf("LookupAsm returned incomplete objects after member removal: %v", got)
	}
}

func TestProgramFactsObjKeySingleSourceOfTruth(t *testing.T) {
	facts := &ProgramFacts{
		SharedStd:        true,
		MainInitHash:     "a1b2c3d4e5f6",
		FloatToUint32Sat: true,
		GOROOTMinor:      26,
		UseLTO:           true,
		ModeKeySuffix:    "_san_address",
		BackendKeySuffix: "_bk_kova",
		ExtraPkgs:        map[string]*PackageFiles{"fmt": {}},
	}
	ovs := []pkgStringOverride{{Sym: "main.ver", Value: "1.0"}}
	kMain := facts.packageObjKey("aid123_fdeadbeef", true, "msfp", ovs, true)
	kNoCB := facts.packageObjKey("aid123_fdeadbeef", true, "msfp", ovs, false)
	if kMain == kNoCB {
		t.Fatalf("packageObjKey must distinguish HasCCallback: %s", kMain)
	}
	for _, want := range []string{"_em_a1b2c3d4e5f6", "_ms_msfp", "_f2u", "_g26", "_x_", "_cf1", "_lto", "_san_address", "_bk_kova"} {
		if !containsSubstr(kMain, want) {
			t.Fatalf("packageObjKey %q missing expected salt %q", kMain, want)
		}
	}
	pkgs := []*PackageFiles{
		{ImportPath: "bytes", IsStd: true},
		{ImportPath: "fmt", IsStd: true},
		{ImportPath: "runtime", IsStd: true},
		{ImportPath: "internal/runtime/maps", IsStd: true},
		{ImportPath: "example.com/app", IsStd: false},
	}
	keep := facts.KeepAllSafeStd(pkgs)
	if !keep["bytes"] || keep["fmt"] || keep["runtime"] || keep["internal/runtime/maps"] || keep["example.com/app"] {
		t.Fatalf("unexpected KeepAllSafeStd set: %v", keep)
	}
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
