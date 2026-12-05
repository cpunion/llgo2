package mir

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

func TestEndToEndFrontendToVerifiedMIR(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	src := `package demo
import _ "unsafe"

//go:linkname Sqrt C.sqrt
func Sqrt(x float64) float64

//go:linkname Step C.sqlite3_step
func Step(p uintptr) int32

func Compute(n int, p uintptr) int {
	s := 0
	for i := 0; i < n; i = i + 1 {
		_ = Sqrt(2.0)
		_ = Step(p)
		s = s + i
	}
	if s > 10 {
		return s
	}
	return 0
}
`
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "example.com/demo",
		GoVersion: "go1.26",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "compute.go", Src: src}})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}

	hirPkg := hir.Build(cp)
	blob, err := hir.Encode(hirPkg)
	if err != nil {
		t.Fatalf("hir.Encode failed: %v", err)
	}
	reader, err := hir.Open(blob)
	if err != nil {
		t.Fatalf("hir.Open failed: %v", err)
	}

	var compSummary *hir.FuncSummary
	for i := range reader.Pkg.Funcs {
		if reader.Pkg.Str(reader.Pkg.Funcs[i].Name) == "Compute" {
			compSummary = &reader.Pkg.Funcs[i]
			break
		}
	}
	if compSummary == nil {
		t.Fatal("Compute function not found in Unified HIR")
	}
	body, err := reader.DecodeBody(compSummary.ID)
	if err != nil {
		t.Fatalf("DecodeBody failed: %v", err)
	}

	fn, err := BuildFunc(reader.Pkg, compSummary, body, spec)
	if err != nil {
		t.Fatalf("BuildFunc failed: %v", err)
	}
	if err := Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, fn.Format())
	}

	dump := fn.Format()
	if !strings.Contains(dump, "coro.preempt_check") {
		t.Fatalf("expected loop preemption check in MIR:\n%s", dump)
	}
	if !strings.Contains(dump, `foreign.call`) || !strings.Contains(dump, `sym="sqrt" [nonblocking]`) {
		t.Fatalf("expected allowlisted C.sqrt to be [nonblocking]:\n%s", dump)
	}
	if !strings.Contains(dump, `sym="sqlite3_step" [cwrap]`) {
		t.Fatalf("expected ordinary C.sqlite3_step to default to [cwrap]:\n%s", dump)
	}
}

func TestVerifyCatchesInvariantViolations(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	// Missing Mem token on OpStore must be rejected by Verify.
	f := NewFunc("bad", spec)
	c1 := f.Emit(0, OpConstInt, 0, 1, "", 0, 1)
	c2 := f.Emit(0, OpConstInt, 0, 2, "", 0, 1)
	f.Emit(0, OpStore, 0, 0, "", 0, 1, c1, c2) // c2 is NOT a Mem token!
	f.SetReturn(0, NoValue, 0)
	if err := Verify(f); err == nil || !strings.Contains(err.Error(), "Mem token") {
		t.Fatalf("expected Mem token verifier error, got: %v", err)
	}
}

func TestDeadCodeNestedSwitchLabelVerifies(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	src := `package demo
const debugLog = false
func Check(n int) {
	if !debugLog {
		return
	}
	for i := 0; i < n; i++ {
		switch i {
		case 0:
			_ = i
		default:
			_ = i + 1
		}
	}
}
`
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "example.com/demo",
		GoVersion: "go1.26",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "dead.go", Src: src}})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}
	hirPkg := hir.Build(cp)
	for i := range hirPkg.Funcs {
		if hirPkg.Str(hirPkg.Funcs[i].Name) == "Check" {
			fn, err := BuildFunc(hirPkg, &hirPkg.Funcs[i], hirPkg.Bodies[hirPkg.Funcs[i].ID], spec)
			if err != nil {
				t.Fatalf("BuildFunc failed: %v", err)
			}
			if err := Verify(fn); err != nil {
				t.Fatalf("mir.Verify failed on dead-code nested switch label: %v\n%s", err, fn.Format())
			}
			return
		}
	}
	t.Fatal("Check function not found")
}
