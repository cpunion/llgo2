package hir

import (
	"testing"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func TestUnifiedHIRLazyRoundTrip(t *testing.T) {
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

func SumTo(n int) int {
	s := 0
	for i := 0; i < n; i = i + 1 {
		s = s + i
	}
	return s
}

func Add(a, b int) int {
	return a + b
}
`
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "example.com/demo",
		GoVersion: "go1.24",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "demo.go", Src: src}})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}

	pkg := Build(cp)
	blob, err := Encode(pkg)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	// Open must decode Sections 0-2 ONLY, leaving Section 3 bodies undecoded.
	reader, err := Open(blob)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if len(reader.Pkg.Bodies) != 0 {
		t.Fatalf("expected 0 eagerly decoded bodies on Open, got %d", len(reader.Pkg.Bodies))
	}
	if len(reader.Pkg.Funcs) != 4 {
		t.Fatalf("expected 4 func summaries, got %d", len(reader.Pkg.Funcs))
	}

	// Verify summary flags without decoding any body.
	var sumID FuncID
	for _, fn := range reader.Pkg.Funcs {
		switch reader.Pkg.Str(fn.Name) {
		case "Sqrt":
			if fn.Flags&FlagNonBlocking == 0 {
				t.Fatal("Sqrt summary missing FlagNonBlocking")
			}
		case "Step":
			if fn.Flags&FlagNonBlocking != 0 {
				t.Fatal("Step summary must NOT have FlagNonBlocking")
			}
		case "SumTo":
			sumID = fn.ID
			if fn.Flags&FlagLoopPreempt == 0 {
				t.Fatal("SumTo summary missing FlagLoopPreempt")
			}
		}
	}

	// Lazily decode ONLY SumTo in O(1).
	body, err := reader.DecodeBody(sumID)
	if err != nil {
		t.Fatalf("DecodeBody(SumTo) failed: %v", err)
	}
	if body == nil || len(body.Stmts) == 0 {
		t.Fatalf("expected non-empty SumTo body, got %+v", body)
	}
	if len(reader.Pkg.Bodies) != 1 {
		t.Fatalf("expected strictly 1 decoded body after lazy decode, got %d", len(reader.Pkg.Bodies))
	}
}
