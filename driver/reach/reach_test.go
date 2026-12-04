package reach

import (
	"testing"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/target"
)

type memImp map[string]*types2.Package

func (m memImp) Import(path string) (*types2.Package, error) {
	if path == "unsafe" {
		return types2.Unsafe, nil
	}
	return m[path], nil
}

func buildTestHIR(t *testing.T, pkgPath, src string, imp memImp, depHIRs map[string]*hir.Package) (*hir.Reader, *types2.Package) {
	t.Helper()
	spec, _ := target.Resolve("darwin", "arm64", "")
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:  pkgPath,
		Target:   spec,
		Importer: imp,
	}, []frontend.SourceFile{{Name: pkgPath + ".go", Src: src}})
	if err != nil {
		t.Fatalf("ParseAndCheck %s: %v", pkgPath, err)
	}
	hp := hir.BuildWithDeps(cp, depHIRs)
	blob, err := hir.Encode(hp)
	if err != nil {
		t.Fatal(err)
	}
	r, err := hir.Open(blob)
	if err != nil {
		t.Fatal(err)
	}
	return r, cp.Pkg
}

func TestPureInitPruning(t *testing.T) {
	imp := memImp{}
	depHIRs := map[string]*hir.Package{}

	// 1. purepkg: init only populates its own package global (like unicode).
	rPure, pPure := buildTestHIR(t, "purepkg", `package purepkg
var Table = []int{1, 2, 3, 4}
func Lookup(i int) int { return Table[i] }
`, imp, depHIRs)
	imp["purepkg"] = pPure
	depHIRs["purepkg"] = rPure.Pkg

	// 2. sidepkg: init calls println (impure side effect -> MUST NOT be pruned!).
	rSide, pSide := buildTestHIR(t, "sidepkg", `package sidepkg
func init() { println("side effect") }
func Unused() int { return 1 }
`, imp, depHIRs)
	imp["sidepkg"] = pSide
	depHIRs["sidepkg"] = rSide.Pkg

	// 3. midpkg: imports purepkg for Helper(), but Fast() does NOT touch purepkg!
	rMid, pMid := buildTestHIR(t, "midpkg", `package midpkg
import "purepkg"
func Helper(i int) int { return purepkg.Lookup(i) }
func Fast(x int) int { return x + 1 }
`, imp, depHIRs)
	imp["midpkg"] = pMid
	depHIRs["midpkg"] = rMid.Pkg

	// 4. main: calls midpkg.Fast (never Helper -> purepkg is dead!), blank-imports sidepkg.
	rMain, _ := buildTestHIR(t, "app", `package main
import (
	"midpkg"
	_ "sidepkg"
)
func main() { _ = midpkg.Fast(41) }
`, imp, depHIRs)

	rep := Analyze("app", map[string]*hir.Reader{
		"purepkg": rPure,
		"sidepkg": rSide,
		"midpkg":  rMid,
		"app":     rMain,
	}, nil)

	if !rep.InitPure["purepkg"] {
		t.Fatalf("expected purepkg.init to be classified pure")
	}
	if rep.InitPure["sidepkg"] {
		t.Fatalf("expected sidepkg.init to be classified impure")
	}
	if rep.ReachablePkgs["purepkg"] || rep.ReachableInits["purepkg"] {
		t.Fatalf("expected unused purepkg to be pruned, got reachable=%v init=%v", rep.ReachablePkgs["purepkg"], rep.ReachableInits["purepkg"])
	}
	if !rep.ReachablePkgs["sidepkg"] || !rep.ReachableInits["sidepkg"] {
		t.Fatalf("expected impure sidepkg.init to be preserved!")
	}
	if !rep.ReachablePkgs["midpkg"] {
		t.Fatalf("expected midpkg to be reachable")
	}
}
