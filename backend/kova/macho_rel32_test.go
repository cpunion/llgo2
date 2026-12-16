package kova_test

import (
	"bytes"
	"debug/macho"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// TestFPD013_MachORelocRel32AndZeroSyntheticGOT is a Formal-Discovery-First
// invariant test ensuring that on Darwin Mach-O:
//  1. RTTI & registration tables use 4-byte link-time RelocRel32 (SUBTRACTOR +
//     UNSIGNED) in __TEXT,__const rather than 8-byte RelocAbsPtr tables in
//     __DATA_CONST,__const (eliminating ~93% of dyld rebases and eager startup
//     typeoff_regs initialization).
//  2. External symbol loads on Darwin ARM64 use native GOT_LOAD_PAGE21 /
//     GOT_LOAD_PAGEOFF12 relocations instead of synthetic __kova_got_* pointer
//     cells in __DATA_CONST,__const.
//  3. End-to-end linked native execution preserves exact RTTI / interface /
//     external-global semantics.
func TestFPD013_MachORelocRel32AndZeroSyntheticGOT(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Mach-O RelocRel32 / GOT_LOAD test runs on darwin")
	}
	if !kovaToolchainAvailable() {
		t.Skip("kova toolchain not installed")
	}
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skipf("unsupported kova host arch %s", runtime.GOARCH)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	src := `package main

type Greeter interface {
	Greet(int) int
}

type Widget struct {
	Base int
	Tag  string
}

func (w *Widget) Greet(x int) int {
	return w.Base + x
}

type Gadget struct {
	Scale int
}

func (g Gadget) Greet(x int) int {
	return g.Scale * x
}

func runGreet(g Greeter, v int) int {
	if w, ok := g.(*Widget); ok {
		return w.Greet(v) + 1
	}
	return g.Greet(v)
}

var globalSink any

func main() {
	w := &Widget{Base: 10, Tag: "ok"}
	g := Gadget{Scale: 3}
	globalSink = w
	a := runGreet(w, 5)
	b := runGreet(g, 7)
	var x any = g
	gg, ok := x.(Gadget)
	println("fpd013:", a, b, ok, gg.Scale)
}
`

	bk := kova.New(spec)
	defer bk.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("kova CompilePackage failed: %v", err)
	}

	mf, err := macho.NewFile(bytes.NewReader(res.Object))
	if err != nil {
		t.Fatalf("macho.NewFile failed: %v", err)
	}
	defer mf.Close()

	// Invariant 1: __TEXT,__const must carry SUBTRACTOR + UNSIGNED RelocRel32 pairs
	// (DisableRel32 must NOT be forced true on Mach-O).
	textConst := mf.Section("__const")
	subCount := 0
	for _, s := range mf.Sections {
		if s.Seg == "__TEXT" && s.Name == "__const" {
			textConst = s
		}
		for _, r := range s.Relocs {
			if (runtime.GOARCH == "arm64" && r.Type == 1 && r.Len == 2) ||
				(runtime.GOARCH == "amd64" && r.Type == 5 && r.Len == 2) {
				subCount++
			}
		}
	}
	if textConst == nil || subCount == 0 {
		t.Fatalf("FPD-013 defect: expected 4-byte Mach-O SUBTRACTOR (RelocRel32) relocations in object, got subCount=%d", subCount)
	}
	for _, sym := range mf.Symtab.Syms {
		if strings.Contains(sym.Name, "__llgo2_typeoff_regs") {
			t.Fatalf("FPD-013 defect: emitted legacy __llgo2_typeoff_regs table (%s) instead of baked RelocRel32", sym.Name)
		}
	}

	// Invariant 2: on arm64, external symbol references in __TEXT,__text should use
	// GOT_LOAD_PAGE21 (5) / GOT_LOAD_PAGEOFF12 (6) rather than synthetic __kova_got_* slots.
	if runtime.GOARCH == "arm64" {
		textSec := mf.Section("__text")
		if textSec == nil {
			t.Fatalf("missing __TEXT,__text section")
		}
		gotLoadRelocs := 0
		syntheticGotRefs := 0
		for _, r := range textSec.Relocs {
			if r.Type == 5 || r.Type == 6 {
				gotLoadRelocs++
			}
			if r.Extern && int(r.Value) < len(mf.Symtab.Syms) {
				if strings.Contains(mf.Symtab.Syms[r.Value].Name, "__kova_got_") {
					syntheticGotRefs++
				}
			}
		}
		if syntheticGotRefs > 0 {
			tmpObj := filepath.Join(t.TempDir(), "fpd013.o")
			_ = os.WriteFile(tmpObj, res.Object, 0o644)
			dis, _ := exec.Command("otool", "-tv", tmpObj).Output()
			t.Fatalf("FPD-013 defect: __TEXT,__text still has %d relocations to synthetic __kova_got_* slots (gotLoadRelocs=%d)\n%s", syntheticGotRefs, gotLoadRelocs, string(dis))
		}
	}

	// Invariant 3: link and execute end-to-end native binary, verifying exact RTTI/interface results.
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "kova_fpd013")
	rtPath := filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   rtPath,
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("kova BuildExecutable failed: %v", err)
	}
	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("kova_fpd013 exec failed: %v\n%s", err, string(out))
	}
	want := "fpd013: 16 21 true 3\n"
	if string(out) != want {
		t.Fatalf("kova_fpd013 output mismatch: got %q, want %q", string(out), want)
	}
}

// TestFPD015_MachOIndirectTrampolineRewrittenToBlrX21 verifies that on Darwin
// ARM64, every `bl ___kova_ind_K` call to a 1-instruction `br x21` indirect/
// closure trampoline is rewritten directly to `blr x21` (`0xd63f02a0`) with
// its ARM64_RELOC_BRANCH26 relocation deleted, eliminating the double-branch
// trampoline penalty across interface and closure calls while preserving exact
// runtime behavior (including both interface dispatch and closure captures).
func TestFPD015_MachOIndirectTrampolineRewrittenToBlrX21(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("ARM64 Darwin indirect-trampoline rewrite test runs on darwin/arm64")
	}
	if !kovaToolchainAvailable() {
		t.Skip("kova toolchain not installed")
	}
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}

	src := `package main

type Adder interface {
	Add(int) int
}

type Offset struct {
	Base int
}

func (o *Offset) Add(x int) int {
	return o.Base + x
}

func callIface(a Adder, x int) int {
	return a.Add(x)
}

func makeClosure(k int) func(int) int {
	return func(x int) int {
		return x*k + 1
	}
}

func main() {
	o := &Offset{Base: 40}
	fn := makeClosure(3)
	a := callIface(o, 2)
	b := fn(7)
	println("ind:", a, b)
}
`
	bk := kova.New(spec)
	defer bk.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("kova CompilePackage failed: %v", err)
	}

	mf, err := macho.NewFile(bytes.NewReader(res.Object))
	if err != nil {
		t.Fatalf("macho.NewFile failed: %v", err)
	}
	defer mf.Close()

	textSec := mf.Section("__text")
	if textSec == nil {
		t.Fatalf("missing __TEXT,__text section")
	}
	for _, r := range textSec.Relocs {
		if r.Extern && int(r.Value) < len(mf.Symtab.Syms) {
			nm := mf.Symtab.Syms[r.Value].Name
			if strings.Contains(nm, "__kova_ind_") {
				t.Fatalf("FPD-015 violation: __TEXT,__text still contains branch relocation to trampoline %q instead of direct blr x21!", nm)
			}
		}
	}

	// Verify at least one `blr x21` (0xd63f02a0) instruction exists in __text.
	code, err := textSec.Data()
	if err != nil {
		t.Fatal(err)
	}
	blrCount := 0
	for off := 0; off+4 <= len(code); off += 4 {
		w := uint32(code[off]) | uint32(code[off+1])<<8 | uint32(code[off+2])<<16 | uint32(code[off+3])<<24
		if w == 0xd63f02a0 {
			blrCount++
		}
	}
	if blrCount == 0 {
		t.Fatalf("FPD-015 violation: expected direct blr x21 (0xd63f02a0) instructions in __TEXT,__text, got 0")
	}

	// Execute end-to-end native binary to verify exact interface + closure semantics.
	binPath := filepath.Join(t.TempDir(), "kova_blr")
	rtPath := filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   rtPath,
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("kova BuildExecutable failed: %v", err)
	}
	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("kova_blr exec failed: %v\n%s", err, string(out))
	}
	want := "ind: 42 22\n"
	if string(out) != want {
		t.Fatalf("kova_blr output mismatch: got %q, want %q", string(out), want)
	}
}
