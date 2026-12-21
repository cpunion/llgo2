package driver

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/lower"
	"github.com/xgo-dev/llgo2/target"
)

type inspectBackend struct {
	mu    sync.Mutex
	units map[string]*backend.Unit
}

func (b *inspectBackend) CompileUnit(unit *backend.Unit, opts backend.Options) (*backend.Result, error) {
	b.mu.Lock()
	if b.units == nil {
		b.units = make(map[string]*backend.Unit)
	}
	b.units[unit.PkgPath] = unit
	b.mu.Unlock()
	return &backend.Result{Object: []byte{0}}, nil
}
func (b *inspectBackend) CompileLL(string, backend.Options) (*backend.Result, error) {
	return &backend.Result{Object: []byte{0}}, nil
}
func (b *inspectBackend) Close() error { return nil }

func requireModernStdlibGOROOT(t *testing.T) {
	t.Helper()
	for _, pkg := range []string{"internal/chacha8rand", "internal/runtime/maps"} {
		if _, err := os.Stat(filepath.Join(runtime.GOROOT(), "src", filepath.FromSlash(pkg))); err != nil {
			t.Skipf("requires Go 1.24+ GOROOT with %s: %v", pkg, err)
		}
	}
}

func TestCrossPkgInlineCanonicalPrimitivesAndMaps(t *testing.T) {
	requireModernStdlibGOROOT(t)
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	src := `package main
import "reflect"
func main() {
	m := map[int64]int64{1: 2, 3: 4}
	var s int64
	for k, v := range m { s += k + v }
	rv := reflect.ValueOf(struct{ A bool; B []int }{true, []int{1, 2}})
	if rv.Field(0).Bool() { s += int64(rv.Field(1).Len()) + int64(rv.NumField()) }
	println(s)
}
`
	if err := os.WriteFile(filepath.Join(td, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "go.mod"), []byte("module testinl\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ib := &inspectBackend{}
	_, err = BuildModule(BuildModuleRequest{
		ModuleDir:   td,
		EntryPkg:    ".",
		GOROOT:      runtime.GOROOT(),
		Target:      spec,
		Backend:     ib,
		CacheDir:    filepath.Join(td, "cache"),
		CompileOnly: true,
		Opts:        backend.Options{OptLevel: backend.OptO3, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("BuildModule: %v", err)
	}
	checkNoCall := func(pkgPath, callerSym, calleeSym string) {
		t.Helper()
		u := ib.units[pkgPath]
		if u == nil {
			t.Fatalf("unit %s was not compiled", pkgPath)
		}
		lowered := lower.LowerUnit(u, lower.UnitOptions{
			Ops:               lower.OpsOptions{OptLevel: backend.OptO3},
			EnableSmallInline: true,
			EnableGCShadow:    true,
		})
		for _, fn := range lowered.Funcs {
			if callerSym != "" && fn.Name != callerSym {
				continue
			}
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpCall && v.AuxSym == calleeSym {
					t.Fatalf("expected %s -> %s to be inlined in %s, but OpCall remained", fn.Name, calleeSym, pkgPath)
				}
			}
		}
	}
	// 1. Canonical primitive TypeIDs let internal/abi.(*MapType).IndirectKey/IndirectElem
	//    inline into internal/runtime/maps without failing RTypeRefs mismatch.
	checkNoCall("internal/runtime/maps", "internal/runtime/maps.(*table).getWithKey", "internal/abi.(*MapType).IndirectKey")
	checkNoCall("internal/runtime/maps", "internal/runtime/maps.(*table).getWithKey", "internal/abi.(*MapType).IndirectElem")
	checkNoCall("internal/runtime/maps", "internal/runtime/maps.(*Iter).Next", "internal/abi.(*MapType).IndirectKey")
	// 2. runtime.llgo2MapIterNext inlines pure 0-call leaf (*Iter).Key and (*Iter).Elem.
	checkNoCall("runtime", "runtime.llgo2MapIterNext", "internal/runtime/maps.(*Iter).Key")
	checkNoCall("runtime", "runtime.llgo2MapIterNext", "internal/runtime/maps.(*Iter).Elem")
	// 3. Caller inlines reflect.Value.Len AND reflect.Value.Field (which returns
	//    struct literals from non-entry branches) across package boundaries.
	checkNoCall("testinl", "testinl.main", "reflect.Value.Len")
	checkNoCall("testinl", "testinl.main", "reflect.Value.Field")
}

func TestEffectiveCrossPkgInlineCostColdPanicDiscount(t *testing.T) {
	fs := &hir.FuncSummary{InlineCost: 180}
	panicBody := &hir.FuncBody{
		Stmts: []hir.Stmt{
			{
				Kind: hir.StmtIf,
				Cond: hir.Expr{Kind: hir.ExprLocal},
				Body: []hir.Stmt{
					{Kind: hir.StmtAssign, Target: hir.Expr{Kind: hir.ExprLocal}, Expr: hir.Expr{Kind: hir.ExprConstInt}},
					{Kind: hir.StmtExpr, Expr: hir.Expr{Kind: hir.ExprPanic, Args: []hir.Expr{
						{Kind: hir.ExprMakeIface, Args: []hir.Expr{
							{Kind: hir.ExprConstString},
							{Kind: hir.ExprConstInt},
						}},
					}}},
				},
			},
			{Kind: hir.StmtReturn, Expr: hir.Expr{Kind: hir.ExprLocal}},
		},
	}
	eff := effectiveCrossPkgInlineCost(fs, panicBody)
	if eff >= fs.InlineCost {
		t.Fatalf("expected cold panic branch to be discounted: raw=%d eff=%d", fs.InlineCost, eff)
	}
	// Negative control: normal non-panicking branch MUST NOT be discounted.
	normalBody := &hir.FuncBody{
		Stmts: []hir.Stmt{
			{
				Kind: hir.StmtIf,
				Cond: hir.Expr{Kind: hir.ExprLocal},
				Body: []hir.Stmt{
					{Kind: hir.StmtReturn, Expr: hir.Expr{Kind: hir.ExprConstInt}},
				},
			},
			{Kind: hir.StmtReturn, Expr: hir.Expr{Kind: hir.ExprLocal}},
		},
	}
	if effNorm := effectiveCrossPkgInlineCost(fs, normalBody); effNorm != fs.InlineCost {
		t.Fatalf("expected non-panicking branch to keep full cost %d, got %d", fs.InlineCost, effNorm)
	}
}

func TestHOFAndCapturedClosureEndToEnd(t *testing.T) {
	requireModernStdlibGOROOT(t)
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	src := `package main

type ring[T any] struct {
	data []T
}

func reduce[T int64 | float64](r *ring[T], fn func(T, T) T) T {
	var acc T
	for _, v := range r.data {
		acc = fn(acc, v)
	}
	return acc
}

func useHOF(r *ring[int64]) int64 {
	return reduce(r, func(a, b int64) int64 { return a + b })
}

func useSpectral(v, out []float64) {
	evalA := func(i, j int) float64 {
		return 1.0 / float64(((i+j)*(i+j+1))/2+i+1)
	}
	multAv := func(v, out []float64) {
		for i := range out {
			var s float64
			for j := range v {
				s += evalA(i, j) * v[j]
			}
			out[i] = s
		}
	}
	multAv(v, out)
}

func main() {
	r := &ring[int64]{data: []int64{1, 2, 3}}
	println(useHOF(r))
	v := []float64{1, 2}
	out := make([]float64, 2)
	useSpectral(v, out)
	println(out[0])
}
`
	if err := os.WriteFile(filepath.Join(td, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "go.mod"), []byte("module testclos\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ib := &inspectBackend{}
	_, err = BuildModule(BuildModuleRequest{
		ModuleDir:   td,
		EntryPkg:    ".",
		GOROOT:      runtime.GOROOT(),
		Target:      spec,
		Backend:     ib,
		CacheDir:    filepath.Join(td, "cache"),
		CompileOnly: true,
		Opts:        backend.Options{OptLevel: backend.OptO3, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("BuildModule: %v", err)
	}
	u := ib.units["testclos"]
	if u == nil {
		t.Fatal("missing testclos unit")
	}
	low := lower.LowerUnit(u, lower.UnitOptions{
		Ops:               lower.OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	for _, fn := range low.Funcs {
		if fn.Name == "testclos.useHOF" || fn.Name == "testclos.useSpectral.func2" {
			for vi := range fn.Values {
				v := &fn.Values[vi]
				if v.Op == mir.OpCallClosure {
					t.Fatalf("expected %s to devirtualize and inline closure, but OpCallClosure v%d sym=%q remained", fn.Name, vi, v.AuxSym)
				}
			}
		}
	}
}

func TestCrossPkgInlineColdPanicAndEmptyIfaceVTable(t *testing.T) {
	requireModernStdlibGOROOT(t)
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	src := `package main

import (
	"reflect"
	"strings"
)

func walkVal(v reflect.Value) int64 {
	switch v.Kind() {
	case reflect.Int64:
		return v.Int()
	case reflect.Float64:
		return int64(v.Float())
	}
	return 0
}

func buildStr(a string, b byte, m map[string]int64) int64 {
	var sb strings.Builder
	sb.WriteString(a)
	sb.WriteByte(b)
	return m[sb.String()]
}

func main() {
	m := map[string]int64{"hi!": 7}
	println(walkVal(reflect.ValueOf(int64(42))), walkVal(reflect.ValueOf(3.5)), buildStr("hi", '!', m))
}
`
	if err := os.WriteFile(filepath.Join(td, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "go.mod"), []byte("module testcoldpanic\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ib := &inspectBackend{}
	_, err = BuildModule(BuildModuleRequest{
		ModuleDir:   td,
		EntryPkg:    ".",
		GOROOT:      runtime.GOROOT(),
		Target:      spec,
		Backend:     ib,
		CacheDir:    filepath.Join(td, "cache"),
		CompileOnly: true,
		Opts:        backend.Options{OptLevel: backend.OptO3, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("BuildModule: %v", err)
	}
	u := ib.units["testcoldpanic"]
	if u == nil {
		t.Fatal("missing testcoldpanic unit")
	}
	low := lower.LowerUnit(u, lower.UnitOptions{
		Ops:               lower.OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	checkNoCalls := func(fnName string, forbidden ...string) {
		t.Helper()
		forbid := make(map[string]bool, len(forbidden))
		for _, s := range forbidden {
			forbid[s] = true
		}
		found := false
		for _, fn := range low.Funcs {
			if fn.Name != fnName {
				continue
			}
			found = true
			if err := mir.Verify(fn); err != nil {
				t.Fatalf("mir.Verify(%s): %v", fn.Name, err)
			}
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpCall && forbid[v.AuxSym] {
					t.Fatalf("expected %s to inline %s, but OpCall remained", fnName, v.AuxSym)
				}
			}
		}
		if !found {
			t.Fatalf("missing lowered func %s", fnName)
		}
	}
	checkNoCalls("testcoldpanic.walkVal",
		"reflect.Value.Kind", "reflect.flag.kind", "reflect.Value.Int", "reflect.Value.Float")
	checkNoCalls("testcoldpanic.buildStr",
		"strings.(*Builder).WriteString", "strings.(*Builder).WriteByte",
		"strings.(*Builder).copyCheck", "internal/abi.NoEscape", "runtime.mapaccess1_faststr")
	// Verify native non-comma-ok map lookup calls runtime.mapaccess2_faststr directly.
	sawDirectMapAccess2 := false
	for _, fn := range low.Funcs {
		if fn.Name != "testcoldpanic.buildStr" {
			continue
		}
		for i := range fn.Values {
			if fn.Values[i].Op == mir.OpCall && fn.Values[i].AuxSym == "runtime.mapaccess2_faststr" {
				sawDirectMapAccess2 = true
			}
		}
	}
	if !sawDirectMapAccess2 {
		t.Fatalf("expected testcoldpanic.buildStr to call runtime.mapaccess2_faststr directly")
	}
}
