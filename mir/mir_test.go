package mir

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/directive"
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

func TestOpenDeferExtForeignCallDoesNotMutateHIR(t *testing.T) {
	spec, err := target.Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("example.com/demo", "demo", "go1.26", spec.Fingerprint())
	addType := func(td hir.TypeDesc) hir.TypeID {
		id := hir.TypeID(len(pkg.Types))
		pkg.Types = append(pkg.Types, td)
		return id
	}
	ptrTid := addType(hir.TypeDesc{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8})
	f64Tid := addType(hir.TypeDesc{Kind: hir.TypeFloat64, Size: 8, Align: 8})
	fnVoidTid := addType(hir.TypeDesc{Kind: hir.TypeSignature})
	envStructTid := addType(hir.TypeDesc{
		Kind:   hir.TypeStruct,
		Size:   16,
		Align:  8,
		Fields: []hir.FieldDesc{{Name: pkg.Intern("fn"), Type: ptrTid, Offset: 0}, {Name: pkg.Intern("p"), Type: ptrTid, Offset: 8}},
	})
	envPtrTid := addType(hir.TypeDesc{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: envStructTid})

	// Funcs[0] is an unrelated C function (sqrt); must NEVER be called by defer free(p).
	sqrtSym := pkg.Intern("sqrt")
	pkg.Funcs = append(pkg.Funcs, hir.FuncSummary{
		ID:            0,
		Name:          pkg.Intern("cSqrt"),
		Sym:           sqrtSym,
		LinkNamespace: directive.LinkC,
		LinkSymbol:    sqrtSym,
		ParamTypes:    []hir.TypeID{f64Tid},
		ResultTypes:   []hir.TypeID{f64Tid},
	})
	freeSym := pkg.Intern("free")
	pkg.Externals = append(pkg.Externals, hir.ExternalDecl{
		Sym:           freeSym,
		LinkNamespace: directive.LinkC,
		ParamTypes:    []hir.TypeID{ptrTid},
	})

	deferID := hir.FuncID(len(pkg.Funcs))
	deferSym := pkg.Intern("example.com/demo.defer$1")
	pkg.Funcs = append(pkg.Funcs, hir.FuncSummary{
		ID:         deferID,
		Name:       pkg.Intern("defer$1"),
		Sym:        deferSym,
		Flags:      hir.FlagHasBody,
		ParamNames: []hir.StrID{pkg.Intern(".env")},
		ParamTypes: []hir.TypeID{envPtrTid},
	})
	pkg.Bodies[deferID] = &hir.FuncBody{
		Func: deferID,
		Locals: []hir.LocalVar{
			{Name: pkg.Intern(".env"), Type: envPtrTid, IsParam: true},
		},
		Stmts: []hir.Stmt{
			{
				Kind: hir.StmtExpr,
				Expr: hir.Expr{
					Kind:   hir.ExprExtCall,
					ExtSym: freeSym,
					Args: []hir.Expr{
						{
							Kind:     hir.ExprField,
							Type:     ptrTid,
							FieldIdx: 1,
							Args:     []hir.Expr{{Kind: hir.ExprLocal, Type: envPtrTid, LocalIdx: 0}},
						},
					},
				},
			},
		},
	}

	callerID := hir.FuncID(len(pkg.Funcs))
	pkg.Funcs = append(pkg.Funcs, hir.FuncSummary{
		ID:         callerID,
		Name:       pkg.Intern("UseFree"),
		Sym:        pkg.Intern("example.com/demo.UseFree"),
		ParamTypes: []hir.TypeID{ptrTid},
	})
	pkg.Bodies[callerID] = &hir.FuncBody{
		Func: callerID,
		Locals: []hir.LocalVar{
			{Name: pkg.Intern("p"), Type: ptrTid, IsParam: true},
		},
		Stmts: []hir.Stmt{
			{
				Kind: hir.StmtDefer,
				Expr: hir.Expr{
					Kind:    hir.ExprClosure,
					Type:    fnVoidTid,
					FuncRef: deferID,
					Args:    []hir.Expr{{Kind: hir.ExprLocal, Type: ptrTid, LocalIdx: 0}},
				},
			},
			{Kind: hir.StmtReturn},
		},
	}

	callerFn, err := BuildFunc(pkg, &pkg.Funcs[callerID], pkg.Bodies[callerID], spec)
	if err != nil {
		t.Fatalf("BuildFunc(UseFree) failed: %v", err)
	}
	deferFn, err := BuildFunc(pkg, &pkg.Funcs[deferID], pkg.Bodies[deferID], spec)
	if err != nil {
		t.Fatalf("BuildFunc(defer$1) failed: %v", err)
	}
	freeCalls := 0
	for _, fn := range []*Func{callerFn, deferFn} {
		if err := Verify(fn); err != nil {
			t.Fatalf("Verify(%s) failed: %v", fn.Name, err)
		}
		for _, v := range fn.Values {
			if v.Op == OpForeignCall {
				if v.AuxSym == "sqrt" {
					t.Fatalf("open-coded defer corrupted external call to Funcs[0] (sqrt) in %s:\n%s", fn.Name, fn.Format())
				}
				if v.AuxSym == "free" {
					freeCalls++
				}
			}
		}
	}
	// Normal return + unwind path in callerFn + standalone deferFn = 3 free calls.
	if freeCalls < 3 {
		t.Fatalf("expected at least 3 foreign calls to free across normal/unwind/wrapper, got %d", freeCalls)
	}
}
