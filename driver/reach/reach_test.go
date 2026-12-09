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

func TestDemandDrivenGlobalInitPruning(t *testing.T) {
	imp := memImp{}
	depHIRs := map[string]*hir.Package{}

	// heavy: a big dependency referenced ONLY by lib.DefaultTransport (which is unused in appLight).
	rHeavy, pHeavy := buildTestHIR(t, "heavy", `package heavy
var Secret = 99
func Compute(x int) int { return x + Secret }
`, imp, depHIRs)
	imp["heavy"] = pHeavy
	depHIRs["heavy"] = rHeavy.Pkg

	// sub: has a global overridden by lib.init() (like net/http overriding http2.NoBody).
	rSub, pSub := buildTestHIR(t, "sub", `package sub
var Shared int = 1
func GetShared() int { return Shared }
`, imp, depHIRs)
	imp["sub"] = pSub
	depHIRs["sub"] = rSub.Pkg

	// lib: defines an unused heavy global initializer (DefaultTransport), a chained
	// pair (Base -> Derived), an external override in init() (sub.Shared = 42),
	// and a lightweight helper (Fast).
	rLib, pLib := buildTestHIR(t, "lib", `package lib
import (
	"heavy"
	"sub"
)
type Runner interface { Run(int) int }
type heavyRunner struct{}
func (heavyRunner) Run(x int) int { return heavy.Compute(x) }

var DefaultRunner Runner = heavyRunner{}
var Base = []int{10, 20}
var Derived = len(Base) + 5

func init() {
	sub.Shared = 42
}

func Fast(x int) int { return x * 2 }
`, imp, depHIRs)
	imp["lib"] = pLib
	depHIRs["lib"] = rLib.Pkg

	// Case 1: appLight only calls lib.Fast -> heavy & sub MUST be completely pruned,
	// and lib.init's unused deferred statements must be pruned!
	rLight, _ := buildTestHIR(t, "appLight", `package main
import "lib"
func main() { _ = lib.Fast(3) }
`, imp, depHIRs)

	repLight := Analyze("appLight", map[string]*hir.Reader{
		"heavy":    rHeavy,
		"sub":      rSub,
		"lib":      rLib,
		"appLight": rLight,
	}, nil)

	if repLight.ReachablePkgs["heavy"] {
		t.Fatalf("expected unused heavy pkg (referenced only by unused DefaultRunner) to be pruned")
	}
	if repLight.ReachablePkgs["sub"] {
		t.Fatalf("expected unused sub pkg (overridden only by unused sub.Shared) to be pruned")
	}
	if repLight.ReachableInits["lib"] {
		t.Fatalf("expected lib.init to be completely pruned when all its deferred globals are unused")
	}

	// Case 2: appChain reads lib.Derived -> must wake up BOTH lib.Derived and lib.Base,
	// while still pruning heavy and sub!
	rChain, _ := buildTestHIR(t, "appChain", `package main
import "lib"
func main() { _ = lib.Derived }
`, imp, depHIRs)

	repChain := Analyze("appChain", map[string]*hir.Reader{
		"heavy":    rHeavy,
		"sub":      rSub,
		"lib":      rLib,
		"appChain": rChain,
	}, nil)

	if !repChain.ReachableInits["lib"] {
		t.Fatalf("expected lib.init to be reachable when lib.Derived is read")
	}
	if repChain.ReachablePkgs["heavy"] {
		t.Fatalf("expected heavy to remain pruned when only lib.Derived is read")
	}
	if len(repChain.PrunedInitStmts["lib"]) == 0 {
		t.Fatalf("expected unused DefaultRunner/sub.Shared stmts in lib.init to remain pruned")
	}

	// Case 3: appSub reads sub.GetShared() -> must wake up lib.init's `sub.Shared = 42`!
	rAppSub, _ := buildTestHIR(t, "appSub", `package main
import (
	_ "lib"
	"sub"
)
func main() { _ = sub.GetShared() }
`, imp, depHIRs)

	repSub := Analyze("appSub", map[string]*hir.Reader{
		"heavy":  rHeavy,
		"sub":    rSub,
		"lib":    rLib,
		"appSub": rAppSub,
	}, nil)

	if !repSub.ReachablePkgs["lib"] || !repSub.ReachableInits["lib"] {
		t.Fatalf("expected blank-imported lib.init override of sub.Shared to wake up when sub.Shared is read")
	}
	if repSub.ReachablePkgs["heavy"] {
		t.Fatalf("expected heavy to stay pruned when only sub.Shared is read")
	}
}

func TestRuntimeInitFeaturePruning(t *testing.T) {
	// 1. Pure println("hello"): needs none of alloc/concurrency/args/panic.
	rHello, _ := buildTestHIR(t, "hello", `package main
func main() { println("hello") }
`, memImp{}, map[string]*hir.Package{})
	repHello := Analyze("hello", map[string]*hir.Reader{"hello": rHello}, nil)
	if repHello.UsesAlloc || repHello.UsesConcurrency || repHello.UsesArgs || repHello.UsesPanic {
		t.Fatalf("minimal hello should not require runtime init features, got alloc=%v conc=%v args=%v panic=%v",
			repHello.UsesAlloc, repHello.UsesConcurrency, repHello.UsesArgs, repHello.UsesPanic)
	}

	// 2. Heap allocation only: needs alloc, not concurrency.
	rAlloc, _ := buildTestHIR(t, "allocapp", `package main
func main() {
	s := make([]int, 8)
	s[0] = 42
	println(s[0])
}
`, memImp{}, map[string]*hir.Package{})
	repAlloc := Analyze("allocapp", map[string]*hir.Reader{"allocapp": rAlloc}, nil)
	if !repAlloc.UsesAlloc {
		t.Fatalf("expected allocapp to set UsesAlloc")
	}
	if repAlloc.UsesConcurrency {
		t.Fatalf("expected allocapp not to set UsesConcurrency")
	}

	// 3. Goroutine / channel: sets UsesConcurrency.
	rConc, _ := buildTestHIR(t, "concapp", `package main
func main() {
	ch := make(chan int, 1)
	go func() { ch <- 1 }()
	println(<-ch)
}
`, memImp{}, map[string]*hir.Package{})
	repConc := Analyze("concapp", map[string]*hir.Reader{"concapp": rConc}, nil)
	if !repConc.UsesConcurrency {
		t.Fatalf("expected concapp to set UsesConcurrency")
	}

	// 4. Explicit panic: sets UsesPanic.
	rPanic, _ := buildTestHIR(t, "panicapp", `package main
func main() { panic("boom") }
`, memImp{}, map[string]*hir.Package{})
	repPanic := Analyze("panicapp", map[string]*hir.Reader{"panicapp": rPanic}, nil)
	if !repPanic.UsesPanic {
		t.Fatalf("expected panicapp to set UsesPanic")
	}
}

func TestReachAsmPkgDeferredRegistrarNoCascade(t *testing.T) {
	imp := memImp{}
	depHIRs := map[string]*hir.Package{}

	rImpl, pImpl := buildTestHIR(t, "crypto/internal/impl", `package impl
var allImplementations []string
func Register(pkg, name string, avail *bool) { allImplementations = append(allImplementations, pkg+":"+name) }
func List() []string { return allImplementations }
`, imp, depHIRs)
	imp["crypto/internal/impl"] = pImpl
	depHIRs["crypto/internal/impl"] = rImpl.Pkg

	rUsed, pUsed := buildTestHIR(t, "usedasm", `package usedasm
import "crypto/internal/impl"
var useFast = true
func init() { impl.Register("used", "fast", &useFast) }
func Hash(x int) int { if useFast { return x + 1 }; return x }
`, imp, depHIRs)
	imp["usedasm"] = pUsed
	depHIRs["usedasm"] = rUsed.Pkg

	rDead, pDead := buildTestHIR(t, "deadasm", `package deadasm
import "crypto/internal/impl"
var useAVX = true
func init() { impl.Register("dead", "avx", &useAVX) }
func Heavy() int { return 999 }
`, imp, depHIRs)
	imp["deadasm"] = pDead
	depHIRs["deadasm"] = rDead.Pkg

	rApp, _ := buildTestHIR(t, "app", `package main
import (
	"usedasm"
	_ "deadasm"
)
func main() { println(usedasm.Hash(41)) }
`, imp, depHIRs)

	asmRefs := map[string][]string{
		"usedasm": nil,
		"deadasm": nil,
	}
	rep := Analyze("app", map[string]*hir.Reader{
		"crypto/internal/impl": rImpl,
		"usedasm":              rUsed,
		"deadasm":              rDead,
		"app":                  rApp,
	}, asmRefs)

	if !rep.ReachablePkgs["usedasm"] {
		t.Fatalf("expected usedasm to be reachable")
	}
	if rep.ReachablePkgs["deadasm"] {
		t.Fatalf("expected unused deadasm NOT to cascade-wake when usedasm is reached")
	}
}

func TestEnqueueInitWithoutLiveStmtDoesNotMarkInitReachable(t *testing.T) {
	imp := memImp{}
	depHIRs := map[string]*hir.Package{}

	rCrypto, pCrypto := buildTestHIR(t, "crypto", `package crypto
var hashes []func()
func RegisterHash(h uint, f func()) { hashes = append(hashes, f) }
func Checksum(x int) int { return x + 1 }
`, imp, depHIRs)
	imp["crypto"] = pCrypto
	depHIRs["crypto"] = rCrypto.Pkg

	rHash, pHash := buildTestHIR(t, "crypto/md5", `package md5
import "crypto"
func init() { crypto.RegisterHash(1, New) }
func New() {}
func Sum(x int) int { return x + 2 }
`, imp, depHIRs)
	imp["crypto/md5"] = pHash
	depHIRs["crypto/md5"] = rHash.Pkg

	rApp, _ := buildTestHIR(t, "app", `package main
import (
	"crypto"
	"crypto/md5"
)
func main() { println(crypto.Checksum(md5.Sum(40))) }
`, imp, depHIRs)

	rep := Analyze("app", map[string]*hir.Reader{
		"crypto":     rCrypto,
		"crypto/md5": rHash,
		"app":        rApp,
	}, nil)

	if rep.ReachableInits["crypto/md5"] {
		t.Fatalf("expected crypto/md5 init to remain pruned when 0 init statements are live")
	}
	var initFID hir.FuncID
	foundInit := false
	for _, fn := range rHash.Pkg.Funcs {
		if rHash.Pkg.Str(fn.Name) == "init" {
			initFID = fn.ID
			foundInit = true
			break
		}
	}
	if !foundInit {
		t.Fatalf("expected crypto/md5 to contain an init function")
	}
	if rep.ReachableFuncs["crypto/md5"][initFID] {
		t.Fatalf("expected crypto/md5.init (fid=%d) NOT to be marked in ReachableFuncs when 0 init statements are live", initFID)
	}
}
