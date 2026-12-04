package tier0_test

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/tier0"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestTier0ZeroLLVMEvalAndPortableLL(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	src := `package main

func fib(n int) int {
	if n <= 1 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func sumTo(n int) int {
	total := 0
	for i := 1; i <= n; i++ {
		total = total + i
	}
	return total
}

func main() {
	println("tier0:", fib(10), sumTo(10))
}
`

	// 1. Sub-millisecond zero-LLVM pure-Go MIR evaluation!
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "main.go", Src: src}})
	if err != nil {
		t.Fatalf("frontend failed: %v", err)
	}
	hp := hir.Build(cp)
	unit := &backend.Unit{PkgPath: "main", Target: spec, Types: hp.Types}
	for i := range hp.Funcs {
		fs := &hp.Funcs[i]
		mfn, err := mir.BuildFunc(hp, fs, hp.Bodies[fs.ID], spec)
		if err != nil {
			t.Fatal(err)
		}
		unit.Funcs = append(unit.Funcs, mfn)
		unit.Decls = append(unit.Decls, backend.FuncDecl{
			Sym:         mfn.Name,
			ParamTypes:  fs.ParamTypes,
			ResultTypes: fs.ResultTypes,
		})
	}
	unit.EntryMain = "main.main"

	_, evalOut, err := tier0.Eval(unit, "main.main")
	if err != nil {
		t.Fatalf("tier0.Eval failed: %v", err)
	}
	if evalOut != "tier0: 55 55\n" {
		t.Fatalf("tier0.Eval mismatch: got %q, want %q", evalOut, "tier0: 55 55\n")
	}

	// 2. Pure-Go Portable .ll IR emission + native executable build via zero-CGo Tier-0!
	bk := tier0.New(spec)
	defer bk.Close()
	irRes, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO0, EmitIR: true},
	})
	if err != nil {
		t.Fatalf("tier0 CompilePackage failed: %v", err)
	}
	if !strings.Contains(irRes.IR, "define i64 @main.fib(") || !strings.Contains(irRes.IR, "define i32 @main(") {
		t.Fatalf("unexpected portable .ll output:\n%s", irRes.IR)
	}

	// If clang is available on PATH, assemble Tier-0's .ll into a real native binary and run it!
	if _, lookErr := exec.LookPath("clang"); lookErr == nil {
		tmpDir := t.TempDir()
		binPath := filepath.Join(tmpDir, "tier0_app")
		rtPath := filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c")
		_, err = driver.BuildExecutable(driver.CompileRequest{
			PkgPath:    "main",
			GoVersion:  "go1.26",
			Target:     spec,
			Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
			Backend:    bk,
			Opts:       backend.Options{OptLevel: backend.OptO0, EmitObject: true},
			RuntimeC:   rtPath,
			OutputPath: binPath,
		})
		if err != nil {
			t.Fatalf("tier0 BuildExecutable failed: %v", err)
		}
		out, err := exec.Command(binPath).CombinedOutput()
		if err != nil {
			t.Fatalf("tier0 binary failed: %v\n%s", err, string(out))
		}
		if string(out) != "tier0: 55 55\n" {
			t.Fatalf("tier0 binary output mismatch: got %q, want %q", string(out), "tier0: 55 55\n")
		}
	}
}
