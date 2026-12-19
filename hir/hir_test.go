package hir

import (
	"fmt"
	"strings"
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

func TestStaticGlobalInitRelocsRoundTrip(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	src := `package demo

type Config struct {
	Name  string
	Tags  []string
	Pair  [2]string
	Child *Config
	Extra any
}

var StaticCfg = Config{
	Name:  "alpha",
	Tags:  []string{"one", "two"},
	Pair:  [2]string{"left", "right"},
	Child: &Config{Name: "nested"},
	Extra: nil,
}
`
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "example.com/staticglob",
		GoVersion: "go1.26",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "glob.go", Src: src}})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}
	pkg := Build(cp)
	if pkg.HasInit {
		t.Fatalf("expected pure static globals without runtime init(), got HasInit=true")
	}
	blob, err := Encode(pkg)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	reader, err := Open(blob)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	var cfgGlob *GlobalDesc
	for i := range reader.Pkg.Globals {
		if reader.Pkg.Str(reader.Pkg.Globals[i].Name) == "StaticCfg" {
			cfgGlob = &reader.Pkg.Globals[i]
			break
		}
	}
	if cfgGlob == nil {
		t.Fatal("missing StaticCfg global")
	}
	if len(cfgGlob.InitBytes) == 0 || len(cfgGlob.InitRelocs) != 5 {
		t.Fatalf("expected non-empty InitBytes and 5 InitRelocs on StaticCfg, got bytes=%d relocs=%d",
			len(cfgGlob.InitBytes), len(cfgGlob.InitRelocs))
	}
}

func TestSkipDuplicateBlankFuncs(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	f1 := `package blankdemo
type T int
func _() { var x [1]struct{}; _ = x[0] }
func (T) _() {}
func Keep() int { return 42 }
`
	f2 := `package blankdemo
func _() { var y [1]struct{}; _ = y[0] }
func (T) _() {}
`
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "example.com/blankdemo",
		GoVersion: "go1.24",
		Target:    spec,
	}, []frontend.SourceFile{
		{Name: "a.go", Src: f1},
		{Name: "b.go", Src: f2},
	})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}
	pkg := Build(cp)
	if len(pkg.Funcs) != 1 || pkg.Str(pkg.Funcs[0].Name) != "Keep" {
		t.Fatalf("expected only Keep func after skipping blank func _(), got %d funcs", len(pkg.Funcs))
	}
}

func TestInternTypeDedupAndDecodeBodyTransient(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	src := `package dedupdemo

type Box[T any] struct {
	next *Box[T]
	val  T
}

func (b *Box[T]) Get() T { return b.val }
func (b *Box[T]) Set(v T) { b.val = v }
func (b *Box[T]) Next() *Box[T] { return b.next }

type Holder struct {
	A Box[int]
	B Box[int]
	C *Box[int]
	D *Box[int]
	E Box[string]
	F *Box[string]
}

func Use(h *Holder) int {
	h.A.Set(1)
	h.B.Set(2)
	return h.A.Get() + h.B.Get()
}
`
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "example.com/dedupdemo",
		GoVersion: "go1.26",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "dedup.go", Src: src}})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}
	pkg := Build(cp)
	// Before structural internType deduplication, repeated generic instantiations
	// and receiver-less method signatures exploded pkg.Types with hundreds of duplicates.
	if len(pkg.Types) > 80 {
		t.Fatalf("expected deduplicated pkg.Types <= 80, got %d", len(pkg.Types))
	}
	blob, err := Encode(pkg)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	reader, err := Open(blob)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		if (fs.Flags & FlagHasBody) == 0 {
			continue
		}
		body, err := reader.DecodeBodyTransient(fs.ID)
		if err != nil || body == nil {
			t.Fatalf("DecodeBodyTransient(%d) failed: %v", fs.ID, err)
		}
	}
	if len(reader.Pkg.Bodies) != 0 {
		t.Fatalf("DecodeBodyTransient must not populate reader.Pkg.Bodies, got %d cached", len(reader.Pkg.Bodies))
	}
}

func TestConstMapInitAndChunkedCompositeOutlining(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	sb.WriteString("package biglit\n\n")
	sb.WriteString("type Item struct { A string; B int }\n")
	sb.WriteString("func mk(x int) int { return x + 1 }\n\n")
	// 1. Pure constant map literal -> static $cmapk/$cmapv + $mapinit helper.
	sb.WriteString("var ConstMap = map[string]Item{\n")
	for i := 0; i < 8; i++ {
		sb.WriteString("\t\"k" + string(rune('a'+i)) + "\": {A: \"v\", B: 1},\n")
	}
	sb.WriteString("}\n\n")
	// 2. Zero-value constant map literal -> $cmapk + zero-val $mapinit helper.
	sb.WriteString("var SetMap = map[string]struct{}{\n")
	for i := 0; i < 6; i++ {
		sb.WriteString("\t\"s" + string(rune('a'+i)) + "\": {},\n")
	}
	sb.WriteString("}\n\n")
	// 3. Large non-constant slice literal -> $sb + multiple $sc chunks.
	sb.WriteString("var DynSlice = []int{\n")
	for i := 0; i < 70; i++ {
		sb.WriteString("\tmk(1),\n")
	}
	sb.WriteString("}\n\n")
	// 4. Large non-constant map literal -> $mb + multiple $mc chunks.
	sb.WriteString("var DynMap = map[int]int{\n")
	for i := 0; i < 70; i++ {
		sb.WriteString("\t" + fmt.Sprintf("%d: mk(%d),\n", i, i))
	}
	sb.WriteString("}\n\n")
	// 5. Large literal referencing outer local MUST NOT be outlined.
	sb.WriteString("func WithLocal(base int) []int {\n\treturn []int{\n")
	for i := 0; i < 40; i++ {
		sb.WriteString("\t\tbase + 1,\n")
	}
	sb.WriteString("\t}\n}\n")

	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "example.com/biglit",
		GoVersion: "go1.26",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "biglit.go", Src: sb.String()}})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}
	pkg := Build(cp)
	var hasMapInit, hasSB, hasSC, hasMB, hasMC bool
	for _, fn := range pkg.Funcs {
		name := pkg.Str(fn.Name)
		switch {
		case strings.HasPrefix(name, "$mapinit."):
			hasMapInit = true
		case strings.HasPrefix(name, "$sb."):
			hasSB = true
		case strings.HasPrefix(name, "$sc."):
			hasSC = true
		case strings.HasPrefix(name, "$mb."):
			hasMB = true
		case strings.HasPrefix(name, "$mc."):
			hasMC = true
		}
	}
	if !hasMapInit || !hasSB || !hasSC || !hasMB || !hasMC {
		t.Fatalf("expected all composite literal helpers (mapinit=%v sb=%v sc=%v mb=%v mc=%v)",
			hasMapInit, hasSB, hasSC, hasMB, hasMC)
	}
	var hasCMapK, hasCMapV bool
	for _, g := range pkg.Globals {
		name := pkg.Str(g.Name)
		if strings.Contains(name, ".$cmapk.") {
			hasCMapK = true
		}
		if strings.Contains(name, ".$cmapv.") {
			hasCMapV = true
		}
	}
	if !hasCMapK || !hasCMapV {
		t.Fatalf("expected static const map backing tables ($cmapk=%v, $cmapv=%v)", hasCMapK, hasCMapV)
	}
}

func TestInterfaceBoundMethodThunksDistinctSymbols(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	const src = `package demo

type A interface {
	Alpha() int
	Weight(x int) float64
}

type B interface {
	Weight(x int) float64
	Zeta() int
}

func BindBoth(a A, b B) (func(int) float64, func(int) float64) {
	return a.Weight, b.Weight
}
`
	cp, err := frontend.ParseAndCheck(frontend.Config{
		PkgPath:   "example.com/demo",
		GoVersion: "go1.26",
		Target:    spec,
	}, []frontend.SourceFile{{Name: "demo.go", Src: src}})
	if err != nil {
		t.Fatalf("ParseAndCheck failed: %v", err)
	}
	pkg := Build(cp)
	var boundSyms []string
	seen := make(map[string]bool)
	for _, fn := range pkg.Funcs {
		name := pkg.Str(fn.Name)
		if strings.HasSuffix(name, "$bound") {
			if seen[name] {
				t.Fatalf("duplicate $bound thunk symbol %q", name)
			}
			seen[name] = true
			boundSyms = append(boundSyms, name)
		}
	}
	if len(boundSyms) != 2 {
		t.Fatalf("expected 2 distinct $bound thunks for A.Weight and B.Weight, got %d: %v", len(boundSyms), boundSyms)
	}
}
