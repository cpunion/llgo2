package main

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestPkgSpecsSetShorthand(t *testing.T) {
	var specs pkgSpecs
	if err := specs.Set("cmp"); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}
	if len(specs) != 1 {
		t.Fatalf("expected 1 spec, got %d", len(specs))
	}
	if specs[0].pkgPath != "cmp" {
		t.Fatalf("pkgPath mismatch: %q", specs[0].pkgPath)
	}
	if want := filepath.Join("test", "std", "cmp"); specs[0].testDir != want {
		t.Fatalf("testDir mismatch: got %q want %q", specs[0].testDir, want)
	}
}

func TestPkgSpecsSetExplicit(t *testing.T) {
	var specs pkgSpecs
	if err := specs.Set("cmp=test/std/cmp"); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}
	if len(specs) != 1 {
		t.Fatalf("expected 1 spec, got %d", len(specs))
	}
	if specs[0].pkgPath != "cmp" {
		t.Fatalf("pkgPath mismatch: %q", specs[0].pkgPath)
	}
	if specs[0].testDir != "test/std/cmp" {
		t.Fatalf("testDir mismatch: %q", specs[0].testDir)
	}
}

func TestDocParserAndCollectMissing(t *testing.T) {
	doc := `package demo

CONSTANTS
const (
	Alpha = 1
	internalConst = 2
)
const Beta = 3

VARIABLES
var GlobalErr = errors.New("boom")

FUNCTIONS
func DoWork(x int) int

TYPES
type Box struct{}
func (b *Box) Open() error
`
	p := newDocParser([]byte(doc))
	if err := p.parse(); err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	syms := p.symbols()
	var keys []string
	for _, s := range syms {
		keys = append(keys, symbolKey(s))
	}
	sort.Strings(keys)
	want := []string{"Alpha", "Beta", "Box", "Box.Open", "DoWork", "GlobalErr"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("parsed symbols = %v, want %v", keys, want)
	}

	used := map[string]bool{"Alpha": true, "Beta": true, "Box": true, "GlobalErr": true}
	missing := collectMissing(syms, used, "demo", false)
	sort.Strings(missing)
	if !reflect.DeepEqual(missing, []string{"Box.Open", "DoWork"}) {
		t.Fatalf("collectMissing = %v, want [Box.Open DoWork]", missing)
	}

	uncalled := collectUncalledCallables(syms, map[string]bool{"DoWork": true}, "demo")
	if !reflect.DeepEqual(uncalled, []string{"Box.Open"}) {
		t.Fatalf("collectUncalledCallables = %v, want [Box.Open]", uncalled)
	}
}

func TestUsedSymbolsBehaviorAndDotImport(t *testing.T) {
	tmp := t.TempDir()
	modFile := filepath.Join(tmp, "go.mod")
	if err := os.WriteFile(modFile, []byte("module example.com/symchk\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	testSrc := `package symchk_test

import (
	"cmp"
	"testing"
)

func TestDemo(t *testing.T) {
	_ = cmp.Compare[int]
	if got := cmp.Less(1, 2); !got {
		t.Fatal("expected 1 < 2")
	}
}
`
	if err := os.WriteFile(filepath.Join(tmp, "demo_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	usage, err := usedSymbols(tmp, "cmp", modFile)
	if err != nil {
		t.Fatalf("usedSymbols failed: %v", err)
	}
	if !usage.used["Compare"] || !usage.used["Less"] {
		t.Fatalf("expected Compare and Less in used: %v", usage.used)
	}
	if usage.called["Compare"] || !usage.called["Less"] {
		t.Fatalf("expected Less called and Compare uncalled: %v", usage.called)
	}

	// Verify dot import rejection.
	dotDir := t.TempDir()
	dotMod := filepath.Join(dotDir, "go.mod")
	if err := os.WriteFile(dotMod, []byte("module example.com/dotchk\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dotSrc := `package dotchk_test
import . "cmp"
import "testing"
func TestDot(t *testing.T) { _ = Less(1, 2) }
`
	if err := os.WriteFile(filepath.Join(dotDir, "dot_test.go"), []byte(dotSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := usedSymbols(dotDir, "cmp", dotMod); err == nil {
		t.Fatalf("expected dot import rejection error")
	}
}
